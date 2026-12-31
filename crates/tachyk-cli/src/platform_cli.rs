//! Versioned platform packages and GitOps repository generator (`tachyk platform`).
//!
//! Renders a deterministic, version-pinned GitOps repository layout for Argo CD
//! or Flux containing a curated tachyk platform stack:
//! - Monitoring (Prometheus-compatible `kube-prometheus-stack` plus embedded
//!   tachyk Grafana dashboards from `dashboards/`)
//! - Logging (`loki`)
//! - Policy enforcement (`kyverno` plus baseline policies)
//! - Optional cluster backups (`velero`)
//! - Built-in Gateway API (`gateway.networking.k8s.io/v1`) with automatic ACME
//!   TLS and `tachyk ui` exposure (no Traefik or cert-manager defaults)
//! - CI validation, drift-detection, and automated upgrade-PR workflows

use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

/// Published JSON Schema (Draft 2020-12) embedded into the binary for offline reference.
pub const PLATFORM_SCHEMA_JSON: &str = include_str!("../../../schemas/tachyk-platform.schema.json");

const API_VERSION: &str = "platform.tachyk.dev/v1alpha1";
const KIND: &str = "PlatformConfig";
const LOCK_FILE_NAME: &str = "platform-lock.json";
const LATEST_PACKAGE_VERSION: &str = "1.1.0";

const EMBEDDED_DASHBOARDS: &[(&str, &str)] = &[
    (
        "control-plane-api-latency",
        include_str!("../../../dashboards/control-plane-api-latency.json"),
    ),
    (
        "networking-dns-ebpf-cni",
        include_str!("../../../dashboards/networking-dns-ebpf-cni.json"),
    ),
    (
        "node-autoscaler",
        include_str!("../../../dashboards/node-autoscaler.json"),
    ),
    (
        "node-cgroup-v2-psi",
        include_str!("../../../dashboards/node-cgroup-v2-psi.json"),
    ),
    (
        "raft-io-uring-wal",
        include_str!("../../../dashboards/raft-io-uring-wal.json"),
    ),
];

/// CLI subcommands for `tachyk platform`.
#[derive(Subcommand, Debug)]
pub enum PlatformCmd {
    /// Scaffold a starter platform package configuration file (tachyk-platform.yaml).
    Init {
        /// Output path for the configuration file.
        #[arg(long, default_value = "tachyk-platform.yaml")]
        output: PathBuf,
        /// Fleet configuration name (DNS label).
        #[arg(long, default_value = "tachyk-platform")]
        name: String,
        /// GitOps controller to target (argocd or flux).
        #[arg(long, value_enum, default_value_t = GitOpsEngine::Argocd)]
        engine: GitOpsEngine,
        /// Primary cluster target name.
        #[arg(long, default_value = "production")]
        cluster: String,
        /// Git repository URL where rendered manifests will be committed.
        #[arg(
            long,
            default_value = "https://github.com/example/tachyk-platform-gitops.git"
        )]
        repo_url: String,
        /// Pinned platform package catalog version.
        #[arg(long, default_value = LATEST_PACKAGE_VERSION)]
        package_version: String,
        /// Enable optional Velero backups in the scaffolded configuration.
        #[arg(long)]
        with_backups: bool,
        /// Include an example isolated Cell target alongside the cluster target.
        #[arg(long)]
        with_cell: Option<String>,
        /// Overwrite an existing configuration file.
        #[arg(long)]
        force: bool,
    },
    /// Validate a platform package configuration file against schema rules.
    Validate {
        /// Path to the platform configuration file (YAML or JSON).
        #[arg(long, default_value = "tachyk-platform.yaml")]
        config: PathBuf,
        /// Print the embedded JSON Schema (Draft 2020-12) and exit.
        #[arg(long)]
        print_schema: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List built-in versioned platform package sets and their pinned component versions.
    Catalog {
        /// Show details for a single catalog version.
        #[arg(long)]
        version: Option<String>,
        /// Print only the latest built-in catalog version (plain text, one line).
        #[arg(long, conflicts_with_all = ["json", "version"])]
        latest: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Render a deterministic GitOps repository layout (Argo CD or Flux) and CI pipelines.
    Render {
        /// Path to the platform configuration file.
        #[arg(long, default_value = "tachyk-platform.yaml")]
        config: PathBuf,
        /// Target directory for the generated GitOps repository.
        #[arg(long, default_value = "./platform-gitops")]
        output: PathBuf,
        /// Drift check mode: fail if existing files differ from freshly rendered output.
        #[arg(long)]
        check: bool,
        /// Remove previously managed files listed in platform-lock.json that are no longer rendered.
        #[arg(long)]
        prune: bool,
        /// Override CI template generation (none, github, gitlab, all).
        #[arg(long, value_enum)]
        ci: Option<CiOverride>,
        /// Emit machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },
    /// Show differences between rendered manifests and an output directory or a target catalog version.
    Diff {
        /// Path to the platform configuration file.
        #[arg(long, default_value = "tachyk-platform.yaml")]
        config: PathBuf,
        /// Existing rendered directory to compare against (ignored when --to-version is set).
        #[arg(long, default_value = "./platform-gitops")]
        output: PathBuf,
        /// Preview the rendered diff for upgrading to a specific catalog version.
        #[arg(long)]
        to_version: Option<String>,
        /// Limit --to-version preview to a single cluster or Cell target.
        #[arg(long)]
        target: Option<String>,
        /// Exit with non-zero status when differences are found.
        #[arg(long)]
        exit_code: bool,
    },
    /// Upgrade pinned packageVersion in config (all targets or a single cluster/Cell) and optionally re-render.
    Upgrade {
        /// Path to the platform configuration file.
        #[arg(long, default_value = "tachyk-platform.yaml")]
        config: PathBuf,
        /// Optional GitOps output directory to re-render after upgrading the config.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Target catalog version (defaults to latest built-in catalog version).
        #[arg(long, default_value = LATEST_PACKAGE_VERSION)]
        to_version: String,
        /// Upgrade only a single cluster or Cell target (otherwise upgrades all targets and defaults).
        #[arg(long)]
        target: Option<String>,
        /// Preview planned version changes and manifest diff without writing files.
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum GitOpsEngine {
    Argocd,
    Flux,
}

impl GitOpsEngine {
    fn as_str(self) -> &'static str {
        match self {
            Self::Argocd => "argocd",
            Self::Flux => "flux",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CiOverride {
    None,
    Github,
    Gitlab,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CiProvider {
    Github,
    Gitlab,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Cluster,
    Cell,
}

impl TargetKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Cluster => "cluster",
            Self::Cell => "cell",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AcmeEnvironment {
    Production,
    Staging,
}

impl AcmeEnvironment {
    fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Staging => "staging",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyEnforcement {
    Audit,
    Enforce,
}

impl PolicyEnforcement {
    fn kyverno_validation_action(self) -> &'static str {
        match self {
            Self::Audit => "Audit",
            Self::Enforce => "Deny",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlatformConfig {
    pub api_version: String,
    pub kind: String,
    pub metadata: PlatformMetadata,
    pub spec: PlatformSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlatformMetadata {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlatformSpec {
    pub gitops: GitOpsSpec,
    #[serde(default)]
    pub ci: CiSpec,
    pub defaults: TargetDefaults,
    pub targets: Vec<TargetSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GitOpsSpec {
    pub engine: GitOpsEngine,
    pub repo_url: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default = "default_path_prefix")]
    pub path_prefix: String,
}

fn default_branch() -> String {
    "main".to_string()
}

fn default_path_prefix() -> String {
    ".".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CiSpec {
    #[serde(default = "default_ci_providers")]
    pub providers: Vec<CiProvider>,
    #[serde(default = "default_ci_runner")]
    pub runner: Vec<String>,
    #[serde(default = "default_ci_config_path")]
    pub config_path: String,
}

impl Default for CiSpec {
    fn default() -> Self {
        Self {
            providers: default_ci_providers(),
            runner: default_ci_runner(),
            config_path: default_ci_config_path(),
        }
    }
}

fn default_ci_providers() -> Vec<CiProvider> {
    vec![CiProvider::Github]
}

fn default_ci_runner() -> Vec<String> {
    vec![
        "self-hosted".into(),
        "Linux".into(),
        "X64".into(),
        "hetzner".into(),
        "tachyk".into(),
    ]
}

fn default_ci_config_path() -> String {
    "tachyk-platform.yaml".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TargetDefaults {
    pub package_version: String,
    #[serde(default)]
    pub gateway: GatewayConfig,
    #[serde(default)]
    pub components: ComponentsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TargetSpec {
    pub name: String,
    pub kind: TargetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell_name: Option<String>,
    #[serde(default = "default_destination_server")]
    pub destination_server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<GatewayConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub components: Option<ComponentsConfig>,
}

fn default_destination_server() -> String {
    "https://kubernetes.default.svc".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GatewayConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_gateway_ns")]
    pub namespace: String,
    #[serde(default = "default_gateway_class")]
    pub gateway_class_name: String,
    #[serde(default)]
    pub acme: AcmeConfig,
    #[serde(default)]
    pub ui: UiRouteConfig,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            namespace: default_gateway_ns(),
            gateway_class_name: default_gateway_class(),
            acme: AcmeConfig::default(),
            ui: UiRouteConfig::default(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_gateway_ns() -> String {
    "tachyk-system".to_string()
}

fn default_gateway_class() -> String {
    "tachyk".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcmeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_acme_email")]
    pub email: String,
    #[serde(default = "default_acme_env")]
    pub environment: AcmeEnvironment,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            email: default_acme_email(),
            environment: default_acme_env(),
        }
    }
}

fn default_acme_email() -> String {
    "platform@example.com".to_string()
}

fn default_acme_env() -> AcmeEnvironment {
    AcmeEnvironment::Production
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UiRouteConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_ui_hostname")]
    pub hostname: String,
    #[serde(default = "default_ui_service")]
    pub service_name: String,
    #[serde(default = "default_ui_ns")]
    pub service_namespace: String,
    #[serde(default = "default_ui_port")]
    pub service_port: u16,
}

impl Default for UiRouteConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            hostname: default_ui_hostname(),
            service_name: default_ui_service(),
            service_namespace: default_ui_ns(),
            service_port: default_ui_port(),
        }
    }
}

fn default_ui_hostname() -> String {
    "ui.platform.example.com".to_string()
}

fn default_ui_service() -> String {
    "tachyk-ui".to_string()
}

fn default_ui_ns() -> String {
    "kube-system".to_string()
}

fn default_ui_port() -> u16 {
    8080
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ComponentsConfig {
    #[serde(default)]
    pub monitoring: MonitoringConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub policies: PoliciesConfig,
    #[serde(default)]
    pub backups: BackupsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MonitoringConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_monitoring_ns")]
    pub namespace: String,
    #[serde(default = "default_grafana_host")]
    pub grafana_hostname: String,
    #[serde(default = "default_true")]
    pub dashboards: bool,
    #[serde(default = "default_monitoring_retention")]
    pub retention: String,
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            namespace: default_monitoring_ns(),
            grafana_hostname: default_grafana_host(),
            dashboards: true,
            retention: default_monitoring_retention(),
        }
    }
}

fn default_monitoring_ns() -> String {
    "monitoring".to_string()
}

fn default_grafana_host() -> String {
    "grafana.platform.example.com".to_string()
}

fn default_monitoring_retention() -> String {
    "15d".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_logging_ns")]
    pub namespace: String,
    #[serde(default = "default_logging_retention")]
    pub retention: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            namespace: default_logging_ns(),
            retention: default_logging_retention(),
        }
    }
}

fn default_logging_ns() -> String {
    "logging".to_string()
}

fn default_logging_retention() -> String {
    "168h".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PoliciesConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_policies_ns")]
    pub namespace: String,
    #[serde(default = "default_enforcement")]
    pub enforcement: PolicyEnforcement,
}

impl Default for PoliciesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            namespace: default_policies_ns(),
            enforcement: default_enforcement(),
        }
    }
}

fn default_policies_ns() -> String {
    "kyverno".to_string()
}

fn default_enforcement() -> PolicyEnforcement {
    PolicyEnforcement::Audit
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_backups_ns")]
    pub namespace: String,
    #[serde(default = "default_backups_schedule")]
    pub schedule: String,
    #[serde(default = "default_backups_retention_days")]
    pub retention_days: u16,
    #[serde(default = "default_backups_bucket")]
    pub bucket: String,
}

impl Default for BackupsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            namespace: default_backups_ns(),
            schedule: default_backups_schedule(),
            retention_days: default_backups_retention_days(),
            bucket: default_backups_bucket(),
        }
    }
}

fn default_backups_ns() -> String {
    "velero".to_string()
}

fn default_backups_schedule() -> String {
    "0 2 * * *".to_string()
}

fn default_backups_retention_days() -> u16 {
    30
}

fn default_backups_bucket() -> String {
    "tachyk-backups".to_string()
}

/// Pinned Helm chart metadata inside a versioned platform package catalog entry.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PinnedChart {
    pub chart: &'static str,
    pub repository: &'static str,
    pub version: &'static str,
    pub app_version: &'static str,
}

/// Immutable versioned platform package set.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageCatalogEntry {
    pub version: &'static str,
    pub released: &'static str,
    pub notes: &'static str,
    pub argocd: PinnedChart,
    pub flux: PinnedChart,
    pub monitoring: PinnedChart,
    pub logging: PinnedChart,
    pub policies: PinnedChart,
    pub backups: PinnedChart,
}

pub fn builtin_catalog() -> Vec<PackageCatalogEntry> {
    vec![
        PackageCatalogEntry {
            version: "1.0.0",
            released: "2026-12-01",
            notes: "Initial pinned tachyk platform package baseline.",
            argocd: PinnedChart {
                chart: "argo-cd",
                repository: "https://argoproj.github.io/argo-helm",
                version: "10.19.0",
                app_version: "v3.6.5",
            },
            flux: PinnedChart {
                chart: "flux2",
                repository: "https://fluxcd-community.github.io/helm-charts",
                version: "2.19.0",
                app_version: "2.9.0",
            },
            monitoring: PinnedChart {
                chart: "kube-prometheus-stack",
                repository: "https://prometheus-community.github.io/helm-charts",
                version: "95.0.0",
                app_version: "v0.95.0",
            },
            logging: PinnedChart {
                chart: "loki",
                repository: "https://grafana.github.io/helm-charts",
                version: "7.7.0",
                app_version: "3.6.20",
            },
            policies: PinnedChart {
                chart: "kyverno",
                repository: "https://kyverno.github.io/kyverno/",
                version: "3.9.0",
                app_version: "v1.19.0",
            },
            backups: PinnedChart {
                chart: "velero",
                repository: "https://vmware-tanzu.github.io/helm-charts",
                version: "12.1.0",
                app_version: "1.18.0",
            },
        },
        PackageCatalogEntry {
            version: "1.1.0",
            released: "2026-12-30",
            notes: "Pinned to chart versions verified against tachyk in docs/helm-compatibility-matrix.json.",
            argocd: PinnedChart {
                chart: "argo-cd",
                repository: "https://argoproj.github.io/argo-helm",
                version: "10.20.14",
                app_version: "v3.6.7",
            },
            flux: PinnedChart {
                chart: "flux2",
                repository: "https://fluxcd-community.github.io/helm-charts",
                version: "2.20.0",
                app_version: "2.10.0",
            },
            monitoring: PinnedChart {
                chart: "kube-prometheus-stack",
                repository: "https://prometheus-community.github.io/helm-charts",
                version: "96.11.0",
                app_version: "v0.96.0",
            },
            logging: PinnedChart {
                chart: "loki",
                repository: "https://grafana.github.io/helm-charts",
                version: "7.8.0",
                app_version: "3.6.21",
            },
            policies: PinnedChart {
                chart: "kyverno",
                repository: "https://kyverno.github.io/kyverno/",
                version: "3.10.0",
                app_version: "v1.20.0",
            },
            backups: PinnedChart {
                chart: "velero",
                repository: "https://vmware-tanzu.github.io/helm-charts",
                version: "12.2.6",
                app_version: "1.18.2",
            },
        },
    ]
}

pub fn lookup_catalog(version: &str) -> Option<PackageCatalogEntry> {
    builtin_catalog()
        .into_iter()
        .find(|entry| entry.version == version)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlatformLock {
    api_version: String,
    engine: GitOpsEngine,
    targets: BTreeMap<String, LockedTarget>,
    files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LockedTarget {
    kind: TargetKind,
    package_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cell_name: Option<String>,
}

/// Entrypoint for `tachyk platform <subcommand>`.
pub fn run_platform_cmd(cmd: PlatformCmd) -> Result<(), Box<dyn Error>> {
    match cmd {
        PlatformCmd::Init {
            output,
            name,
            engine,
            cluster,
            repo_url,
            package_version,
            with_backups,
            with_cell,
            force,
        } => cmd_init(
            &output,
            &name,
            engine,
            &cluster,
            &repo_url,
            &package_version,
            with_backups,
            with_cell.as_deref(),
            force,
        ),
        PlatformCmd::Validate {
            config,
            print_schema,
            json,
        } => {
            if print_schema {
                print!("{PLATFORM_SCHEMA_JSON}");
                Ok(())
            } else {
                cmd_validate(&config, json)
            }
        }
        PlatformCmd::Catalog {
            version,
            latest,
            json,
        } => {
            if latest {
                println!("{LATEST_PACKAGE_VERSION}");
                Ok(())
            } else {
                cmd_catalog(version.as_deref(), json)
            }
        }
        PlatformCmd::Render {
            config,
            output,
            check,
            prune,
            ci,
            json,
        } => cmd_render(&config, &output, check, prune, ci, json),
        PlatformCmd::Diff {
            config,
            output,
            to_version,
            target,
            exit_code,
        } => cmd_diff(
            &config,
            &output,
            to_version.as_deref(),
            target.as_deref(),
            exit_code,
        ),
        PlatformCmd::Upgrade {
            config,
            output,
            to_version,
            target,
            dry_run,
            json,
        } => cmd_upgrade(
            &config,
            output.as_deref(),
            &to_version,
            target.as_deref(),
            dry_run,
            json,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_init(
    output: &Path,
    name: &str,
    engine: GitOpsEngine,
    cluster: &str,
    repo_url: &str,
    package_version: &str,
    with_backups: bool,
    with_cell: Option<&str>,
    force: bool,
) -> Result<(), Box<dyn Error>> {
    if output.exists() && !force {
        return Err(format!(
            "{} already exists (pass --force to overwrite)",
            output.display()
        )
        .into());
    }
    if lookup_catalog(package_version).is_none() {
        return Err(format!(
            "unknown packageVersion '{package_version}'; run 'tachyk platform catalog' to list available versions"
        )
        .into());
    }

    let mut targets = vec![TargetSpec {
        name: cluster.to_string(),
        kind: TargetKind::Cluster,
        cell_name: None,
        destination_server: default_destination_server(),
        package_version: Some(package_version.to_string()),
        gateway: None,
        components: None,
    }];
    if let Some(cell) = with_cell {
        targets.push(TargetSpec {
            name: format!("{cell}-cell"),
            kind: TargetKind::Cell,
            cell_name: Some(cell.to_string()),
            destination_server: default_destination_server(),
            package_version: Some(package_version.to_string()),
            gateway: None,
            components: None,
        });
    }

    let mut components = ComponentsConfig::default();
    components.backups.enabled = with_backups;

    let cfg = PlatformConfig {
        api_version: API_VERSION.to_string(),
        kind: KIND.to_string(),
        metadata: PlatformMetadata {
            name: name.to_string(),
        },
        spec: PlatformSpec {
            gitops: GitOpsSpec {
                engine,
                repo_url: repo_url.to_string(),
                branch: default_branch(),
                path_prefix: default_path_prefix(),
            },
            ci: CiSpec::default(),
            defaults: TargetDefaults {
                package_version: package_version.to_string(),
                gateway: GatewayConfig::default(),
                components,
            },
            targets,
        },
    };

    let errors = validate_config(&cfg);
    if !errors.is_empty() {
        return Err(format!("invalid init parameters:\n- {}", errors.join("\n- ")).into());
    }

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let yaml = serde_saphyr::to_string(&cfg)?;
    fs::write(output, yaml)?;
    println!(
        "Wrote platform configuration to {} (engine={}, packageVersion={}, targets={})",
        output.display(),
        engine.as_str(),
        package_version,
        cfg.spec.targets.len()
    );
    Ok(())
}

fn load_config(path: &Path) -> Result<PlatformConfig, Box<dyn Error>> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
    let cfg: PlatformConfig = if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?
    } else {
        serde_saphyr::from_str(&raw)
            .map_err(|e| format!("invalid YAML in {}: {e}", path.display()))?
    };
    Ok(cfg)
}

/// Relative repository paths that are safe to embed verbatim in generated CI scripts.
fn is_safe_repo_path(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('/')
        && !s.split('/').any(|seg| seg == "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

/// Characters allowed in values that are embedded in generated YAML, Markdown,
/// or CI scripts. Excludes quotes, whitespace other than none, `#`, and control
/// characters so a configuration value cannot terminate a scalar or start a new
/// YAML node.
fn is_safe_scalar(s: &str, extra: &[u8]) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') || extra.contains(&b)
        })
}

fn is_safe_hostname(s: &str) -> bool {
    is_safe_scalar(s, b"") && s.len() <= 253 && !s.starts_with('.') && !s.ends_with('.')
}

fn is_safe_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.contains('@')
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
        && is_safe_hostname(domain)
}

/// Retention durations such as `15d`, `168h`, or `360h0m0s`.
fn is_safe_retention(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Cron expressions: digits and the operators `*`, `,`, `-`, `/`, separated by spaces.
fn is_safe_cron(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b' ' | b'*' | b',' | b'-' | b'/'))
}

fn is_safe_bucket(s: &str) -> bool {
    (3..=63).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

/// Returns true when `rel` is a relative path that stays inside its base directory.
fn is_confined_relative_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.contains('\\')
        && !rel.contains('\0')
        && p.is_relative()
        && p.components().all(|c| {
            matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        })
}

/// Refuses to write or delete through a symbolic link, or below a symbolic-link
/// directory, so rendered output cannot escape the output directory.
fn ensure_no_symlink_on_path(base: &Path, rel: &str) -> Result<(), Box<dyn Error>> {
    if !is_confined_relative_path(rel) {
        return Err(format!(
            "refusing to write '{rel}': path is not confined to the output directory"
        )
        .into());
    }
    let mut current = base.to_path_buf();
    if fs::symlink_metadata(&current).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "refusing to write into '{}': output directory is a symbolic link",
            base.display()
        )
        .into());
    }
    for comp in Path::new(rel).components() {
        current.push(comp);
        if fs::symlink_metadata(&current).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!(
                "refusing to write '{}': '{}' is a symbolic link",
                rel,
                current.display()
            )
            .into());
        }
    }
    Ok(())
}

fn is_dns_label(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validates a parsed `PlatformConfig` against all published JSON Schema constraints.
pub fn validate_config(cfg: &PlatformConfig) -> Vec<String> {
    let mut errs = Vec::new();
    if cfg.api_version != API_VERSION {
        errs.push(format!(
            "apiVersion must be '{API_VERSION}' (got '{}')",
            cfg.api_version
        ));
    }
    if cfg.kind != KIND {
        errs.push(format!("kind must be '{KIND}' (got '{}')", cfg.kind));
    }
    if !is_dns_label(&cfg.metadata.name) {
        errs.push(format!(
            "metadata.name '{}' must be a valid DNS label (lowercase alphanumeric and '-')",
            cfg.metadata.name
        ));
    }
    if cfg.spec.gitops.repo_url.trim().is_empty() {
        errs.push("spec.gitops.repoUrl must not be empty".into());
    } else if !is_safe_scalar(&cfg.spec.gitops.repo_url, b":/@+~") {
        errs.push(
            "spec.gitops.repoUrl may only contain letters, digits, and '.', '_', '-', ':', '/', '@', '+', '~'"
                .into(),
        );
    }
    let prefix = cfg.spec.gitops.path_prefix.trim();
    if !(prefix.is_empty() || prefix == "." || is_safe_repo_path(prefix.trim_matches('/')))
        || prefix.starts_with('/')
    {
        errs.push(format!(
            "spec.gitops.pathPrefix '{}' must be '.' or a relative path of letters, digits, '.', '_', '-', and '/' without '..'",
            cfg.spec.gitops.path_prefix
        ));
    }
    if cfg.spec.gitops.branch.trim().is_empty() {
        errs.push("spec.gitops.branch must not be empty".into());
    }
    if !cfg.spec.gitops.branch.is_empty() && !is_safe_repo_path(&cfg.spec.gitops.branch) {
        errs.push(format!(
            "spec.gitops.branch '{}' may only contain letters, digits, '.', '_', '-', and '/'",
            cfg.spec.gitops.branch
        ));
    }
    for label in &cfg.spec.ci.runner {
        if label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            errs.push(format!(
                "spec.ci.runner label '{label}' may only contain letters, digits, '.', '_', and '-'"
            ));
        }
    }
    if cfg.spec.ci.runner.is_empty() {
        errs.push("spec.ci.runner must contain at least one runner label".into());
    }
    if !is_safe_repo_path(&cfg.spec.ci.config_path) {
        errs.push(format!(
            "spec.ci.configPath '{}' must be a relative path of letters, digits, '.', '_', '-', and '/'",
            cfg.spec.ci.config_path
        ));
    }
    let mut seen_providers = BTreeSet::new();
    for p in &cfg.spec.ci.providers {
        if !seen_providers.insert(*p) {
            errs.push("spec.ci.providers must not contain duplicate entries".into());
        }
    }
    if lookup_catalog(&cfg.spec.defaults.package_version).is_none() {
        errs.push(format!(
            "spec.defaults.packageVersion '{}' is not a known catalog version",
            cfg.spec.defaults.package_version
        ));
    }
    validate_gateway(
        "spec.defaults.gateway",
        &cfg.spec.defaults.gateway,
        &mut errs,
    );
    validate_components(
        "spec.defaults.components",
        &cfg.spec.defaults.components,
        &mut errs,
    );

    if cfg.spec.targets.is_empty() {
        errs.push("spec.targets must contain at least one cluster or Cell".into());
    }
    let mut seen_targets = BTreeSet::new();
    for (idx, target) in cfg.spec.targets.iter().enumerate() {
        let prefix = format!("spec.targets[{idx}]");
        if !is_dns_label(&target.name) {
            errs.push(format!(
                "{prefix}.name '{}' must be a valid DNS label",
                target.name
            ));
        }
        if !seen_targets.insert(target.name.clone()) {
            errs.push(format!("duplicate target name '{}'", target.name));
        }
        if let Some(cell_name) = &target.cell_name {
            if target.kind != TargetKind::Cell {
                errs.push(format!(
                    "{prefix}.cellName is only valid when kind is 'cell'"
                ));
            }
            if !is_dns_label(cell_name) {
                errs.push(format!(
                    "{prefix}.cellName '{cell_name}' must be a valid DNS label"
                ));
            }
        }
        if target.destination_server.trim().is_empty() {
            errs.push(format!("{prefix}.destinationServer must not be empty"));
        } else if !is_safe_scalar(&target.destination_server, b":/@+~") {
            errs.push(format!(
                "{prefix}.destinationServer may only contain letters, digits, and '.', '_', '-', ':', '/', '@', '+', '~'"
            ));
        }
        if let Some(ver) = &target.package_version
            && lookup_catalog(ver).is_none()
        {
            errs.push(format!(
                "{prefix}.packageVersion '{ver}' is not a known catalog version"
            ));
        }
        if let Some(gw) = &target.gateway {
            validate_gateway(&format!("{prefix}.gateway"), gw, &mut errs);
        }
        if let Some(comp) = &target.components {
            validate_components(&format!("{prefix}.components"), comp, &mut errs);
        }
    }
    errs
}

fn validate_gateway(prefix: &str, gw: &GatewayConfig, errs: &mut Vec<String>) {
    if !is_dns_label(&gw.namespace) {
        errs.push(format!(
            "{prefix}.namespace '{}' must be a valid DNS label",
            gw.namespace
        ));
    }
    if !is_dns_label(&gw.gateway_class_name) {
        errs.push(format!(
            "{prefix}.gatewayClassName '{}' must be a valid DNS label",
            gw.gateway_class_name
        ));
    }
    if gw.enabled && gw.acme.enabled && !is_safe_email(&gw.acme.email) {
        errs.push(format!(
            "{prefix}.acme.email '{}' must be a valid email address without quotes or whitespace",
            gw.acme.email
        ));
    }
    if gw.enabled && gw.ui.enabled {
        if gw.ui.hostname.trim().is_empty() {
            errs.push(format!("{prefix}.ui.hostname must not be empty"));
        } else if !is_safe_hostname(&gw.ui.hostname) {
            errs.push(format!(
                "{prefix}.ui.hostname '{}' must be a DNS hostname",
                gw.ui.hostname
            ));
        }
        if !is_dns_label(&gw.ui.service_name) {
            errs.push(format!(
                "{prefix}.ui.serviceName '{}' must be a valid DNS label",
                gw.ui.service_name
            ));
        }
        if !is_dns_label(&gw.ui.service_namespace) {
            errs.push(format!(
                "{prefix}.ui.serviceNamespace '{}' must be a valid DNS label",
                gw.ui.service_namespace
            ));
        }
        if gw.ui.service_port == 0 {
            errs.push(format!(
                "{prefix}.ui.servicePort must be between 1 and 65535"
            ));
        }
    }
}

fn validate_components(prefix: &str, comp: &ComponentsConfig, errs: &mut Vec<String>) {
    if !is_dns_label(&comp.monitoring.namespace) {
        errs.push(format!(
            "{prefix}.monitoring.namespace '{}' must be a valid DNS label",
            comp.monitoring.namespace
        ));
    }
    if !is_dns_label(&comp.logging.namespace) {
        errs.push(format!(
            "{prefix}.logging.namespace '{}' must be a valid DNS label",
            comp.logging.namespace
        ));
    }
    if !is_dns_label(&comp.policies.namespace) {
        errs.push(format!(
            "{prefix}.policies.namespace '{}' must be a valid DNS label",
            comp.policies.namespace
        ));
    }
    if !is_dns_label(&comp.backups.namespace) {
        errs.push(format!(
            "{prefix}.backups.namespace '{}' must be a valid DNS label",
            comp.backups.namespace
        ));
    }
    if !is_safe_retention(&comp.monitoring.retention) {
        errs.push(format!(
            "{prefix}.monitoring.retention '{}' must be an alphanumeric duration such as '15d'",
            comp.monitoring.retention
        ));
    }
    if !comp.monitoring.grafana_hostname.trim().is_empty()
        && !is_safe_hostname(&comp.monitoring.grafana_hostname)
    {
        errs.push(format!(
            "{prefix}.monitoring.grafanaHostname '{}' must be a DNS hostname",
            comp.monitoring.grafana_hostname
        ));
    }
    if !is_safe_retention(&comp.logging.retention) {
        errs.push(format!(
            "{prefix}.logging.retention '{}' must be an alphanumeric duration such as '168h'",
            comp.logging.retention
        ));
    }
    if comp.backups.enabled {
        if !is_safe_cron(&comp.backups.schedule) {
            errs.push(format!(
                "{prefix}.backups.schedule '{}' may only contain digits, spaces, and '*', ',', '-', '/'",
                comp.backups.schedule
            ));
        }
        if !is_safe_bucket(&comp.backups.bucket) {
            errs.push(format!(
                "{prefix}.backups.bucket '{}' must be a bucket name of lowercase letters, digits, '.', and '-'",
                comp.backups.bucket
            ));
        }
        let fields = comp.backups.schedule.split_whitespace().count();
        if fields != 5 {
            errs.push(format!(
                "{prefix}.backups.schedule '{}' must be a 5-field cron expression",
                comp.backups.schedule
            ));
        }
        if comp.backups.retention_days == 0 || comp.backups.retention_days > 3650 {
            errs.push(format!(
                "{prefix}.backups.retentionDays must be between 1 and 3650"
            ));
        }
    }
}

fn cmd_validate(config_path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let cfg = load_config(config_path)?;
    let errors = validate_config(&cfg);
    if json {
        let out = serde_json::json!({
            "valid": errors.is_empty(),
            "config": config_path.display().to_string(),
            "engine": cfg.spec.gitops.engine,
            "targets": cfg.spec.targets.len(),
            "errors": errors,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if errors.is_empty() {
        println!(
            "Configuration {} is valid (engine={}, targets={}).",
            config_path.display(),
            cfg.spec.gitops.engine.as_str(),
            cfg.spec.targets.len()
        );
    } else {
        eprintln!("Configuration {} failed validation:", config_path.display());
        for err in &errors {
            eprintln!("  - {err}");
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("{} validation error(s)", errors.len()).into())
    }
}

fn cmd_catalog(version: Option<&str>, json: bool) -> Result<(), Box<dyn Error>> {
    let all = builtin_catalog();
    let entries: Vec<PackageCatalogEntry> = match version {
        Some(v) => all.into_iter().filter(|e| e.version == v).collect(),
        None => all,
    };
    if entries.is_empty() {
        return Err(format!("unknown catalog version '{}'", version.unwrap_or_default()).into());
    }
    if json {
        let payload = serde_json::json!({
            "latest": LATEST_PACKAGE_VERSION,
            "versions": entries,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }
    for entry in &entries {
        let tag = if entry.version == LATEST_PACKAGE_VERSION {
            " (latest)"
        } else {
            ""
        };
        println!(
            "Package version {}{} — released {}",
            entry.version, tag, entry.released
        );
        println!("  {}", entry.notes);
        println!(
            "  monitoring : {} {} (app {})",
            entry.monitoring.chart, entry.monitoring.version, entry.monitoring.app_version
        );
        println!(
            "  logging    : {} {} (app {})",
            entry.logging.chart, entry.logging.version, entry.logging.app_version
        );
        println!(
            "  policies   : {} {} (app {})",
            entry.policies.chart, entry.policies.version, entry.policies.app_version
        );
        println!(
            "  backups    : {} {} (app {})",
            entry.backups.chart, entry.backups.version, entry.backups.app_version
        );
        println!(
            "  argocd     : {} {} (app {})",
            entry.argocd.chart, entry.argocd.version, entry.argocd.app_version
        );
        println!(
            "  flux       : {} {} (app {})",
            entry.flux.chart, entry.flux.version, entry.flux.app_version
        );
    }
    Ok(())
}

struct ResolvedTarget<'a> {
    spec: &'a TargetSpec,
    package_version: String,
    catalog: PackageCatalogEntry,
    gateway: GatewayConfig,
    components: ComponentsConfig,
}

fn resolve_targets(cfg: &PlatformConfig) -> Result<Vec<ResolvedTarget<'_>>, Box<dyn Error>> {
    let mut out = Vec::with_capacity(cfg.spec.targets.len());
    for target in &cfg.spec.targets {
        let ver = target
            .package_version
            .clone()
            .unwrap_or_else(|| cfg.spec.defaults.package_version.clone());
        let catalog = lookup_catalog(&ver).ok_or_else(|| {
            format!(
                "unknown catalog version '{ver}' for target '{}'",
                target.name
            )
        })?;
        let gateway = target
            .gateway
            .clone()
            .unwrap_or_else(|| cfg.spec.defaults.gateway.clone());
        let components = target
            .components
            .clone()
            .unwrap_or_else(|| cfg.spec.defaults.components.clone());
        out.push(ResolvedTarget {
            spec: target,
            package_version: ver,
            catalog,
            gateway,
            components,
        });
    }
    Ok(out)
}

fn effective_ci_providers(
    cfg: &PlatformConfig,
    ci_override: Option<CiOverride>,
) -> Vec<CiProvider> {
    match ci_override {
        Some(CiOverride::None) => Vec::new(),
        Some(CiOverride::Github) => vec![CiProvider::Github],
        Some(CiOverride::Gitlab) => vec![CiProvider::Gitlab],
        Some(CiOverride::All) => vec![CiProvider::Github, CiProvider::Gitlab],
        None => cfg.spec.ci.providers.clone(),
    }
}

fn repo_rel_path(prefix: &str, rel: &str) -> String {
    let trimmed = prefix.trim().trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        rel.to_string()
    } else {
        format!("{trimmed}/{rel}")
    }
}

fn sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Renders all managed files into an in-memory map of relative path -> file contents.
pub fn render_repository(
    cfg: &PlatformConfig,
    ci_override: Option<CiOverride>,
) -> Result<BTreeMap<String, String>, Box<dyn Error>> {
    let errors = validate_config(cfg);
    if !errors.is_empty() {
        return Err(format!(
            "configuration validation failed:\n- {}",
            errors.join("\n- ")
        )
        .into());
    }
    let targets = resolve_targets(cfg)?;
    let mut files: BTreeMap<String, String> = BTreeMap::new();

    files.insert("README.md".into(), render_repo_readme(cfg, &targets));

    match cfg.spec.gitops.engine {
        GitOpsEngine::Argocd => render_argocd_tree(cfg, &targets, &mut files),
        GitOpsEngine::Flux => render_flux_tree(cfg, &targets, &mut files),
    }

    for target in &targets {
        render_shared_manifests(target, &mut files)?;
    }

    let providers = effective_ci_providers(cfg, ci_override);
    if providers.contains(&CiProvider::Github) {
        files.insert(
            ".github/workflows/platform-validate.yml".into(),
            render_github_validate_workflow(cfg),
        );
        files.insert(
            ".github/workflows/platform-upgrade-pr.yml".into(),
            render_github_upgrade_workflow(cfg),
        );
    }
    if providers.contains(&CiProvider::Gitlab) {
        files.insert(".gitlab-ci.yml".into(), render_gitlab_ci(cfg));
    }

    let mut locked_targets = BTreeMap::new();
    for t in &targets {
        locked_targets.insert(
            t.spec.name.clone(),
            LockedTarget {
                kind: t.spec.kind,
                package_version: t.package_version.clone(),
                cell_name: t.spec.cell_name.clone(),
            },
        );
    }
    let mut locked_files = BTreeMap::new();
    for (path, content) in &files {
        locked_files.insert(path.clone(), sha256_hex(content));
    }
    let lock = PlatformLock {
        api_version: API_VERSION.to_string(),
        engine: cfg.spec.gitops.engine,
        targets: locked_targets,
        files: locked_files,
    };
    files.insert(
        LOCK_FILE_NAME.into(),
        format!("{}\n", serde_json::to_string_pretty(&lock)?),
    );

    Ok(files)
}

fn render_repo_readme(cfg: &PlatformConfig, targets: &[ResolvedTarget<'_>]) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "# {} — tachyk Platform GitOps Repository\n\n",
        cfg.metadata.name
    ));
    s.push_str("Generated by `tachyk platform render`. Do not edit managed manifests by hand; update `tachyk-platform.yaml` and re-render.\n\n");
    s.push_str(&format!(
        "- GitOps engine: `{}`\n",
        cfg.spec.gitops.engine.as_str()
    ));
    s.push_str(&format!(
        "- Source repository: `{}` (branch `{}`)\n",
        cfg.spec.gitops.repo_url, cfg.spec.gitops.branch
    ));
    s.push_str("- Ingress & TLS: built-in tachyk Gateway API (`gateway.networking.k8s.io/v1`) with automatic ACME TLS\n\n");
    s.push_str("## Targets\n\n");
    s.push_str("| Target | Kind | Package Version | Monitoring | Logging | Policies | Backups | Gateway API |\n");
    s.push_str("| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for t in targets {
        s.push_str(&format!(
            "| `{}` | {} | `{}` | {} | {} | {} | {} | {} |\n",
            t.spec.name,
            t.spec.kind.as_str(),
            t.package_version,
            if t.components.monitoring.enabled {
                t.catalog.monitoring.version
            } else {
                "disabled"
            },
            if t.components.logging.enabled {
                t.catalog.logging.version
            } else {
                "disabled"
            },
            if t.components.policies.enabled {
                t.catalog.policies.version
            } else {
                "disabled"
            },
            if t.components.backups.enabled {
                t.catalog.backups.version
            } else {
                "disabled"
            },
            if t.gateway.enabled {
                "enabled"
            } else {
                "disabled"
            },
        ));
    }
    s.push_str("\n## Drift Check & Upgrades\n\n```sh\n");
    s.push_str(&format!(
        "tachyk platform validate --config {}\n",
        cfg.spec.ci.config_path
    ));
    s.push_str(&format!(
        "tachyk platform render --config {} --output . --check\n",
        cfg.spec.ci.config_path
    ));
    s.push_str(&format!(
        "tachyk platform upgrade --config {} --output . --dry-run\n",
        cfg.spec.ci.config_path
    ));
    s.push_str("```\n");
    s
}

fn render_argocd_tree(
    cfg: &PlatformConfig,
    targets: &[ResolvedTarget<'_>],
    files: &mut BTreeMap<String, String>,
) {
    let default_cat = lookup_catalog(&cfg.spec.defaults.package_version)
        .unwrap_or_else(|| builtin_catalog().pop().unwrap());
    files.insert(
        "bootstrap/argocd-values.yaml".into(),
        format!(
            "# Bootstrap Argo CD on tachyk (chart {} {})\n# helm repo add argo {}\n# helm upgrade --install argocd argo/argo-cd --namespace argocd --create-namespace --version {} -f bootstrap/argocd-values.yaml\nglobal:\n  domain: argocd.platform.example.com\nconfigs:\n  params:\n    server.insecure: true\nserver:\n  ingress:\n    enabled: false\n",
            default_cat.argocd.chart,
            default_cat.argocd.version,
            default_cat.argocd.repository,
            default_cat.argocd.version,
        ),
    );

    files.insert(
        "argocd/project.yaml".into(),
        format!(
            "apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nmetadata:\n  name: tachyk-platform\n  namespace: argocd\nspec:\n  description: Version-pinned tachyk platform stack ({})\n  sourceRepos:\n    - '{}'\n    - 'https://prometheus-community.github.io/helm-charts'\n    - 'https://grafana.github.io/helm-charts'\n    - 'https://kyverno.github.io/kyverno/'\n    - 'https://vmware-tanzu.github.io/helm-charts'\n  destinations:\n    - namespace: '*'\n      server: '*'\n  clusterResourceWhitelist:\n    - group: '*'\n      kind: '*'\n",
            cfg.metadata.name, cfg.spec.gitops.repo_url,
        ),
    );

    let mut elements = String::new();
    for t in targets {
        elements.push_str(&format!(
            "          - target: {}\n            kind: {}\n            packageVersion: '{}'\n            server: {}\n",
            t.spec.name,
            t.spec.kind.as_str(),
            t.package_version,
            t.spec.destination_server,
        ));
    }

    let root_path = repo_rel_path(&cfg.spec.gitops.path_prefix, "targets/{{target}}/argocd");
    files.insert(
        "argocd/root-applicationset.yaml".into(),
        format!(
            "apiVersion: argoproj.io/v1alpha1\nkind: ApplicationSet\nmetadata:\n  name: tachyk-platform-targets\n  namespace: argocd\nspec:\n  generators:\n    - list:\n        elements:\n{elements}  template:\n    metadata:\n      name: 'tachyk-platform-{{{{target}}}}'\n      labels:\n        tachyk.dev/target: '{{{{target}}}}'\n        tachyk.dev/target-kind: '{{{{kind}}}}'\n        tachyk.dev/package-version: '{{{{packageVersion}}}}'\n    spec:\n      project: tachyk-platform\n      source:\n        repoURL: '{}'\n        targetRevision: {}\n        path: '{}'\n      destination:\n        server: '{{{{server}}}}'\n        namespace: argocd\n      syncPolicy:\n        automated:\n          prune: true\n          selfHeal: true\n        syncOptions:\n          - CreateNamespace=true\n",
            cfg.spec.gitops.repo_url, cfg.spec.gitops.branch, root_path,
        ),
    );

    for t in targets {
        let base = format!("targets/{}/argocd", t.spec.name);
        let mut resources = Vec::new();

        if t.components.monitoring.enabled {
            resources.push("app-monitoring.yaml");
            files.insert(
                format!("{base}/app-monitoring.yaml"),
                render_argocd_helm_app(
                    t,
                    "monitoring",
                    &t.components.monitoring.namespace,
                    &t.catalog.monitoring,
                    &format!(
                        "          prometheus:\n            prometheusSpec:\n              retention: {}\n          grafana:\n            sidecar:\n              dashboards:\n                enabled: true\n                label: grafana_dashboard\n",
                        t.components.monitoring.retention
                    ),
                ),
            );
            if t.components.monitoring.dashboards {
                resources.push("app-dashboards.yaml");
                let dash_path = repo_rel_path(
                    &cfg.spec.gitops.path_prefix,
                    &format!("targets/{}/manifests/dashboards", t.spec.name),
                );
                files.insert(
                    format!("{base}/app-dashboards.yaml"),
                    render_argocd_path_app(
                        cfg,
                        t,
                        "dashboards",
                        &t.components.monitoring.namespace,
                        &dash_path,
                    ),
                );
            }
        }

        if t.components.logging.enabled {
            resources.push("app-logging.yaml");
            files.insert(
                format!("{base}/app-logging.yaml"),
                render_argocd_helm_app(
                    t,
                    "logging",
                    &t.components.logging.namespace,
                    &t.catalog.logging,
                    &format!(
                        "          deploymentMode: SingleBinary\n          loki:\n            limits_config:\n              retention_period: {}\n            storage:\n              type: filesystem\n            schemaConfig:\n              configs:\n                - from: '2024-04-01'\n                  store: tsdb\n                  object_store: filesystem\n                  schema: v13\n                  index:\n                    prefix: index_\n                    period: 24h\n          singleBinary:\n            replicas: 1\n          backend:\n            replicas: 0\n          read:\n            replicas: 0\n          write:\n            replicas: 0\n",
                        t.components.logging.retention
                    ),
                ),
            );
        }

        if t.components.policies.enabled {
            resources.push("app-policies.yaml");
            files.insert(
                format!("{base}/app-policies.yaml"),
                render_argocd_helm_app(
                    t,
                    "policies",
                    &t.components.policies.namespace,
                    &t.catalog.policies,
                    "          admissionController:\n            replicas: 1\n          backgroundController:\n            replicas: 1\n          cleanupController:\n            replicas: 1\n          reportsController:\n            replicas: 1\n",
                ),
            );
            resources.push("app-policy-rules.yaml");
            let pol_path = repo_rel_path(
                &cfg.spec.gitops.path_prefix,
                &format!("targets/{}/manifests/policies", t.spec.name),
            );
            files.insert(
                format!("{base}/app-policy-rules.yaml"),
                render_argocd_path_app(
                    cfg,
                    t,
                    "policy-rules",
                    &t.components.policies.namespace,
                    &pol_path,
                ),
            );
        }

        if t.components.backups.enabled {
            resources.push("app-backups.yaml");
            files.insert(
                format!("{base}/app-backups.yaml"),
                render_argocd_helm_app(
                    t,
                    "backups",
                    &t.components.backups.namespace,
                    &t.catalog.backups,
                    &format!(
                        "          schedules:\n            daily:\n              schedule: '{}'\n              template:\n                ttl: {}h\n          configuration:\n            backupStorageLocation:\n              - name: default\n                bucket: {}\n",
                        t.components.backups.schedule,
                        u32::from(t.components.backups.retention_days) * 24,
                        t.components.backups.bucket,
                    ),
                ),
            );
        }

        if t.gateway.enabled {
            resources.push("app-gateway.yaml");
            let gw_path = repo_rel_path(
                &cfg.spec.gitops.path_prefix,
                &format!("targets/{}/manifests/gateway", t.spec.name),
            );
            files.insert(
                format!("{base}/app-gateway.yaml"),
                render_argocd_path_app(cfg, t, "gateway", &t.gateway.namespace, &gw_path),
            );
        }

        let mut kust = String::from(
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n",
        );
        for r in resources {
            kust.push_str(&format!("  - {r}\n"));
        }
        files.insert(format!("{base}/kustomization.yaml"), kust);
    }
}

fn render_argocd_helm_app(
    t: &ResolvedTarget<'_>,
    component: &str,
    namespace: &str,
    chart: &PinnedChart,
    values_block: &str,
) -> String {
    // Argo CD renders Helm charts offline, so Helm `lookup` returns nothing and the
    // kube-prometheus-stack Grafana chart generates a new random admin password on
    // every render. Ignore that generated password and the checksum derived from it,
    // otherwise the monitoring Application never reports Synced.
    let prefix = format!("{}-monitoring", t.spec.name);
    let ignore = if component == "monitoring" {
        format!(
            "  ignoreDifferences:\n    - group: \"\"\n      kind: Secret\n      name: {prefix}-grafana\n      jsonPointers:\n        - /data/admin-password\n    - group: apps\n      kind: Deployment\n      name: {prefix}-grafana\n      jqPathExpressions:\n        - .spec.template.metadata.annotations[\"checksum/secret\"]\n"
        )
    } else {
        String::new()
    };
    format!(
        "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: '{}-{component}'\n  namespace: argocd\n  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/target-kind: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  project: tachyk-platform\n  source:\n    repoURL: '{}'\n    chart: {}\n    targetRevision: '{}'\n    helm:\n      valuesObject:\n{values_block}  destination:\n    server: {}\n    namespace: {namespace}\n  syncPolicy:\n    automated:\n      prune: true\n      selfHeal: true\n    syncOptions:\n      - CreateNamespace=true\n      - ServerSideApply=true\n{ignore}",
        t.spec.name,
        t.spec.name,
        t.spec.kind.as_str(),
        t.package_version,
        chart.repository,
        chart.chart,
        chart.version,
        t.spec.destination_server,
    )
}

fn render_argocd_path_app(
    cfg: &PlatformConfig,
    t: &ResolvedTarget<'_>,
    component: &str,
    namespace: &str,
    repo_path: &str,
) -> String {
    format!(
        "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: '{}-{component}'\n  namespace: argocd\n  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/target-kind: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  project: tachyk-platform\n  source:\n    repoURL: '{}'\n    targetRevision: {}\n    path: '{}'\n  destination:\n    server: {}\n    namespace: {namespace}\n  syncPolicy:\n    automated:\n      prune: true\n      selfHeal: true\n    syncOptions:\n      - CreateNamespace=true\n",
        t.spec.name,
        t.spec.name,
        t.spec.kind.as_str(),
        t.package_version,
        cfg.spec.gitops.repo_url,
        cfg.spec.gitops.branch,
        repo_path,
        t.spec.destination_server,
    )
}

fn render_flux_tree(
    cfg: &PlatformConfig,
    targets: &[ResolvedTarget<'_>],
    files: &mut BTreeMap<String, String>,
) {
    let default_cat = lookup_catalog(&cfg.spec.defaults.package_version)
        .unwrap_or_else(|| builtin_catalog().pop().unwrap());
    files.insert(
        "bootstrap/flux-values.yaml".into(),
        format!(
            "# Bootstrap Flux v2 on tachyk (chart {} {})\n# helm repo add fluxcd-community {}\n# helm upgrade --install flux2 fluxcd-community/flux2 --namespace flux-system --create-namespace --version {} -f bootstrap/flux-values.yaml\nhelmController:\n  create: true\nkustomizeController:\n  create: true\nsourceController:\n  create: true\n",
            default_cat.flux.chart,
            default_cat.flux.version,
            default_cat.flux.repository,
            default_cat.flux.version,
        ),
    );

    files.insert(
        "flux/gitrepository.yaml".into(),
        format!(
            "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: tachyk-platform\n  namespace: flux-system\nspec:\n  interval: 1m0s\n  url: '{}'\n  ref:\n    branch: {}\n",
            cfg.spec.gitops.repo_url, cfg.spec.gitops.branch,
        ),
    );

    for t in targets {
        let base = format!("targets/{}/flux", t.spec.name);
        let mut resources = vec!["repositories.yaml"];

        let mut repos = String::new();
        if t.components.monitoring.enabled {
            repos.push_str(&flux_helm_repo(
                "prometheus-community",
                t.catalog.monitoring.repository,
            ));
        }
        if t.components.logging.enabled {
            repos.push_str(&flux_helm_repo("grafana", t.catalog.logging.repository));
        }
        if t.components.policies.enabled {
            repos.push_str(&flux_helm_repo("kyverno", t.catalog.policies.repository));
        }
        if t.components.backups.enabled {
            repos.push_str(&flux_helm_repo(
                "vmware-tanzu",
                t.catalog.backups.repository,
            ));
        }
        files.insert(format!("{base}/repositories.yaml"), repos);

        if t.components.monitoring.enabled {
            resources.push("monitoring-helmrelease.yaml");
            files.insert(
                format!("{base}/monitoring-helmrelease.yaml"),
                flux_helm_release(
                    t,
                    "monitoring",
                    &t.components.monitoring.namespace,
                    "prometheus-community",
                    &t.catalog.monitoring,
                    &format!(
                        "    prometheus:\n    prometheusSpec:\n      retention: {}\n  grafana:\n    sidecar:\n      dashboards:\n        enabled: true\n        label: grafana_dashboard\n",
                        t.components.monitoring.retention
                    ),
                ),
            );
        }

        if t.components.logging.enabled {
            resources.push("logging-helmrelease.yaml");
            files.insert(
                format!("{base}/logging-helmrelease.yaml"),
                flux_helm_release(
                    t,
                    "logging",
                    &t.components.logging.namespace,
                    "grafana",
                    &t.catalog.logging,
                    &format!(
                        "    deploymentMode: SingleBinary\n    loki:\n      limits_config:\n        retention_period: {}\n      storage:\n        type: filesystem\n      schemaConfig:\n        configs:\n          - from: '2024-04-01'\n            store: tsdb\n            object_store: filesystem\n            schema: v13\n            index:\n              prefix: index_\n              period: 24h\n    singleBinary:\n      replicas: 1\n    backend:\n      replicas: 0\n    read:\n      replicas: 0\n    write:\n      replicas: 0\n",
                        t.components.logging.retention
                    ),
                ),
            );
        }

        if t.components.policies.enabled {
            resources.push("policies-helmrelease.yaml");
            files.insert(
                format!("{base}/policies-helmrelease.yaml"),
                flux_helm_release(
                    t,
                    "policies",
                    &t.components.policies.namespace,
                    "kyverno",
                    &t.catalog.policies,
                    "    admissionController:\n      replicas: 1\n    backgroundController:\n      replicas: 1\n    cleanupController:\n      replicas: 1\n    reportsController:\n      replicas: 1\n",
                ),
            );
        }

        if t.components.backups.enabled {
            resources.push("backups-helmrelease.yaml");
            files.insert(
                format!("{base}/backups-helmrelease.yaml"),
                flux_helm_release(
                    t,
                    "backups",
                    &t.components.backups.namespace,
                    "vmware-tanzu",
                    &t.catalog.backups,
                    &format!(
                        "    schedules:\n    daily:\n      schedule: '{}'\n      template:\n        ttl: {}h\n  configuration:\n    backupStorageLocation:\n      - name: default\n        bucket: {}\n",
                        t.components.backups.schedule,
                        u32::from(t.components.backups.retention_days) * 24,
                        t.components.backups.bucket,
                    ),
                ),
            );
        }

        resources.push("manifests-kustomization.yaml");
        let manifests_path = repo_rel_path(
            &cfg.spec.gitops.path_prefix,
            &format!("targets/{}/manifests", t.spec.name),
        );
        files.insert(
            format!("{base}/manifests-kustomization.yaml"),
            format!(
                "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: '{}-manifests'\n  namespace: flux-system\n  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/target-kind: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  interval: 5m0s\n  prune: true\n  sourceRef:\n    kind: GitRepository\n    name: tachyk-platform\n  path: './{manifests_path}'\n",
                t.spec.name,
                t.spec.name,
                t.spec.kind.as_str(),
                t.package_version,
            ),
        );

        let mut kust = String::from(
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n",
        );
        for r in resources {
            kust.push_str(&format!("  - {r}\n"));
        }
        files.insert(format!("{base}/kustomization.yaml"), kust);
    }
}

fn flux_helm_repo(name: &str, url: &str) -> String {
    format!(
        "---\napiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: {name}\n  namespace: flux-system\nspec:\n  interval: 1h0m0s\n  url: '{url}'\n"
    )
}

fn flux_helm_release(
    t: &ResolvedTarget<'_>,
    component: &str,
    namespace: &str,
    repo_name: &str,
    chart: &PinnedChart,
    values_block: &str,
) -> String {
    format!(
        "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: '{}-{component}'\n  namespace: flux-system\n  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/target-kind: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  interval: 10m0s\n  targetNamespace: {namespace}\n  install:\n    createNamespace: true\n  chart:\n    spec:\n      chart: {}\n      version: '{}'\n      sourceRef:\n        kind: HelmRepository\n        name: {repo_name}\n        namespace: flux-system\n  values:\n{values_block}",
        t.spec.name,
        t.spec.name,
        t.spec.kind.as_str(),
        t.package_version,
        chart.chart,
        chart.version,
    )
}

fn render_shared_manifests(
    t: &ResolvedTarget<'_>,
    files: &mut BTreeMap<String, String>,
) -> Result<(), Box<dyn Error>> {
    let base = format!("targets/{}/manifests", t.spec.name);
    let mut top_resources = Vec::new();

    if t.components.monitoring.enabled && t.components.monitoring.dashboards {
        top_resources.push("dashboards");
        let dash_dir = format!("{base}/dashboards");
        let mut dash_kust = String::from(
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - namespace.yaml\n",
        );
        files.insert(
            format!("{dash_dir}/namespace.yaml"),
            format!(
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: {}\n  labels:\n    tachyk.dev/target: {}\n    tachyk.dev/package-version: '{}'\n",
                t.components.monitoring.namespace, t.spec.name, t.package_version
            ),
        );
        for (slug, raw_json) in EMBEDDED_DASHBOARDS {
            let file_name = format!("dashboard-{slug}.yaml");
            dash_kust.push_str(&format!("  - {file_name}\n"));
            let cm = serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": format!("tachyk-dashboard-{slug}"),
                    "namespace": t.components.monitoring.namespace,
                    "labels": {
                        "grafana_dashboard": "1",
                        "tachyk.dev/target": t.spec.name,
                        "tachyk.dev/package-version": t.package_version,
                    }
                },
                "data": {
                    format!("{slug}.json"): raw_json.trim_end(),
                }
            });
            let yaml = serde_saphyr::to_string(&cm)?;
            files.insert(format!("{dash_dir}/{file_name}"), yaml);
        }
        files.insert(format!("{dash_dir}/kustomization.yaml"), dash_kust);
    }

    if t.components.policies.enabled {
        top_resources.push("policies");
        let pol_dir = format!("{base}/policies");
        let action = t
            .components
            .policies
            .enforcement
            .kyverno_validation_action();
        files.insert(
            format!("{pol_dir}/kustomization.yaml"),
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - disallow-privileged.yaml\n  - require-resource-limits.yaml\n".into(),
        );
        // Kyverno 1.20 (chart 3.10) no longer executes legacy kyverno.io ClusterPolicy
        // resources and refuses to install or upgrade while they exist, so the baseline
        // rules are CEL ValidatingPolicy resources (policies.kyverno.io/v1).
        files.insert(
            format!("{pol_dir}/disallow-privileged.yaml"),
            format!(
                "apiVersion: policies.kyverno.io/v1\nkind: ValidatingPolicy\nmetadata:\n  name: tachyk-disallow-privileged\n  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  validationActions:\n    - {action}\n  evaluation:\n    background:\n      enabled: true\n  matchConstraints:\n    resourceRules:\n      - apiGroups: ['']\n        apiVersions: ['v1']\n        operations: ['CREATE', 'UPDATE']\n        resources: ['pods']\n  variables:\n    - name: containers\n      expression: >-\n        object.spec.containers +\n        (has(object.spec.initContainers) ? object.spec.initContainers : []) +\n        (has(object.spec.ephemeralContainers) ? object.spec.ephemeralContainers : [])\n  validations:\n    - expression: >-\n        variables.containers.all(c,\n        !has(c.securityContext) || !has(c.securityContext.privileged) ||\n        c.securityContext.privileged == false)\n      message: Privileged containers are not permitted by the tachyk platform baseline.\n",
                t.spec.name, t.package_version,
            ),
        );
        files.insert(
            format!("{pol_dir}/require-resource-limits.yaml"),
            format!(
                "apiVersion: policies.kyverno.io/v1\nkind: ValidatingPolicy\nmetadata:\n  name: tachyk-require-resource-limits\n  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  validationActions:\n    - {action}\n  evaluation:\n    background:\n      enabled: true\n  matchConstraints:\n    resourceRules:\n      - apiGroups: ['']\n        apiVersions: ['v1']\n        operations: ['CREATE', 'UPDATE']\n        resources: ['pods']\n  validations:\n    - expression: >-\n        object.spec.containers.all(c,\n        has(c.resources) && has(c.resources.limits) && 'memory' in c.resources.limits)\n      message: Containers should declare CPU and memory limits.\n",
                t.spec.name, t.package_version,
            ),
        );
    }

    if t.gateway.enabled {
        top_resources.push("gateway");
        let gw_dir = format!("{base}/gateway");
        let mut gw_res = vec!["namespace.yaml", "gatewayclass.yaml", "gateway.yaml"];

        files.insert(
            format!("{gw_dir}/namespace.yaml"),
            format!(
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: {}\n  labels:\n    tachyk.dev/target: {}\n    tachyk.dev/package-version: '{}'\n",
                t.gateway.namespace, t.spec.name, t.package_version
            ),
        );
        files.insert(
            format!("{gw_dir}/gatewayclass.yaml"),
            format!(
                "apiVersion: gateway.networking.k8s.io/v1\nkind: GatewayClass\nmetadata:\n  name: {}\n  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  controllerName: tachyk.dev/gateway-controller\n",
                t.gateway.gateway_class_name, t.spec.name, t.package_version
            ),
        );

        let acme_annotations = if t.gateway.acme.enabled {
            format!(
                "  annotations:\n    tachyk.dev/acme-enabled: 'true'\n    tachyk.dev/acme-email: '{}'\n    tachyk.dev/acme-environment: '{}'\n",
                t.gateway.acme.email,
                t.gateway.acme.environment.as_str()
            )
        } else {
            String::new()
        };

        files.insert(
            format!("{gw_dir}/gateway.yaml"),
            format!(
                "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata:\n  name: tachyk-platform-gateway\n  namespace: {}\n{acme_annotations}  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  gatewayClassName: {}\n  listeners:\n    - name: http\n      protocol: HTTP\n      port: 80\n      allowedRoutes:\n        namespaces:\n          from: All\n    - name: https\n      protocol: HTTPS\n      port: 443\n      tls:\n        mode: Terminate\n      allowedRoutes:\n        namespaces:\n          from: All\n",
                t.gateway.namespace, t.spec.name, t.package_version, t.gateway.gateway_class_name
            ),
        );

        if t.components.monitoring.enabled {
            gw_res.push("httproute-grafana.yaml");
            files.insert(
                format!("{gw_dir}/httproute-grafana.yaml"),
                format!(
                    "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: platform-grafana\n  namespace: {}\n  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  parentRefs:\n    - name: tachyk-platform-gateway\n      namespace: {}\n  hostnames:\n    - '{}'\n  rules:\n    - matches:\n        - path:\n            type: PathPrefix\n            value: /\n      backendRefs:\n        - name: kube-prometheus-stack-grafana\n          port: 80\n",
                    t.components.monitoring.namespace,
                    t.spec.name,
                    t.package_version,
                    t.gateway.namespace,
                    t.components.monitoring.grafana_hostname,
                ),
            );
        }

        if t.gateway.ui.enabled {
            gw_res.push("httproute-tachyk-ui.yaml");
            files.insert(
                format!("{gw_dir}/httproute-tachyk-ui.yaml"),
                format!(
                    "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: tachyk-ui\n  namespace: {}\n  labels:\n    tachyk.dev/target: '{}'\n    tachyk.dev/package-version: '{}'\nspec:\n  parentRefs:\n    - name: tachyk-platform-gateway\n      namespace: {}\n  hostnames:\n    - '{}'\n  rules:\n    - matches:\n        - path:\n            type: PathPrefix\n            value: /\n      backendRefs:\n        - name: {}\n          port: {}\n",
                    t.gateway.ui.service_namespace,
                    t.spec.name,
                    t.package_version,
                    t.gateway.namespace,
                    t.gateway.ui.hostname,
                    t.gateway.ui.service_name,
                    t.gateway.ui.service_port,
                ),
            );
        }

        let mut gw_kust = String::from(
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n",
        );
        for r in gw_res {
            gw_kust.push_str(&format!("  - {r}\n"));
        }
        files.insert(format!("{gw_dir}/kustomization.yaml"), gw_kust);
    }

    let mut top_kust = String::from(
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n",
    );
    for r in top_resources {
        top_kust.push_str(&format!("  - {r}\n"));
    }
    files.insert(format!("{base}/kustomization.yaml"), top_kust);

    Ok(())
}

fn format_runner_yaml(labels: &[String]) -> String {
    let quoted: Vec<String> = labels
        .iter()
        .map(|l| serde_json::to_string(l).unwrap_or_else(|_| "\"\"".to_string()))
        .collect();
    format!("[{}]", quoted.join(", "))
}

fn render_github_validate_workflow(cfg: &PlatformConfig) -> String {
    let runner = format_runner_yaml(&cfg.spec.ci.runner);
    let branch = cfg.spec.gitops.branch.as_str();
    let config_path = cfg.spec.ci.config_path.as_str();
    r##"name: Platform Validate & Drift Check

on:
  pull_request:
  push:
    branches: [@@BRANCH@@]

permissions:
  contents: read

jobs:
  validate-and-check-drift:
    # Untrusted pull_request runs execute on ephemeral GitHub-hosted runners so
    # they never execute on persistent self-hosted hosts. Pushes to the tracked
    # branch use the configured runner labels.
    runs-on: ${{ fromJSON(github.event_name == 'pull_request' && '"ubuntu-latest"' || '@@RUNNER@@') }}
    steps:
      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Validate platform configuration
        run: tachyk platform validate --config @@CONFIG@@

      - name: Check rendered GitOps manifests for drift
        run: tachyk platform render --config @@CONFIG@@ --output . --check
"##
        .replace("@@BRANCH@@", branch)
        .replace("@@RUNNER@@", &runner)
        .replace("@@CONFIG@@", config_path)
    .to_string()
}

fn render_github_upgrade_workflow(cfg: &PlatformConfig) -> String {
    let runner = format_runner_yaml(&cfg.spec.ci.runner);
    let branch = cfg.spec.gitops.branch.as_str();
    let config_path = cfg.spec.ci.config_path.as_str();
    r##"name: Platform Package Upgrade PR

on:
  schedule:
    - cron: '0 6 * * 1'
  workflow_dispatch:
    inputs:
      target:
        description: Optional single cluster or Cell target to upgrade
        required: false
        default: ''

permissions:
  contents: write
  pull-requests: write

jobs:
  check-upgrade:
    runs-on: @@RUNNER@@
    steps:
      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Upgrade platform package version and re-render
        env:
          TARGET: ${{ inputs.target }}
        run: |
          if [ -n "$TARGET" ]; then
            case "$TARGET" in
              *[!a-z0-9-]*)
                echo "Invalid target name: use lowercase letters, digits, and hyphens." >&2
                exit 1
                ;;
            esac
            tachyk platform upgrade --config @@CONFIG@@ --output . --target "$TARGET"
          else
            tachyk platform upgrade --config @@CONFIG@@ --output .
          fi

      - name: Open upgrade pull request if changes exist
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          if git diff --quiet && [ -z "$(git status --porcelain)" ]; then
            echo "Platform packages are already at the latest version."
            exit 0
          fi
          LATEST=$(tachyk platform catalog --latest)
          case "$LATEST" in
            ''|*[!0-9.]*)
              echo "Unexpected catalog version output." >&2
              exit 1
              ;;
          esac
          BRANCH="chore/platform-upgrade-$LATEST"
          git config user.name "tachyk-platform-bot"
          git config user.email "maintainers@tachyk.dev"
          git checkout -B "$BRANCH"
          git add -A
          git commit -s -m "chore(platform): upgrade package catalog to $LATEST"
          git push --force-with-lease origin "$BRANCH"
          if [ -z "$(gh pr list --head "$BRANCH" --state open --json number --jq '.[].number')" ]; then
            gh pr create --base @@BRANCH@@ --head "$BRANCH" --title "chore(platform): upgrade package catalog to $LATEST" --body "Automated platform package upgrade rendered by \`tachyk platform upgrade\`."
          fi
"##
        .replace("@@BRANCH@@", branch)
        .replace("@@RUNNER@@", &runner)
        .replace("@@CONFIG@@", config_path)
    .to_string()
}

fn render_gitlab_ci(cfg: &PlatformConfig) -> String {
    let config_path = cfg.spec.ci.config_path.as_str();
    r##"stages:
  - validate
  - upgrade

platform-validate:
  stage: validate
  script:
    - tachyk platform validate --config @@CONFIG@@
    - tachyk platform render --config @@CONFIG@@ --output . --check

platform-upgrade-check:
  stage: upgrade
  rules:
    - if: '$CI_PIPELINE_SOURCE == "schedule"'
    - if: '$CI_PIPELINE_SOURCE == "web"'
      when: manual
  script:
    - tachyk platform upgrade --config @@CONFIG@@ --output . --dry-run
"##
    .replace("@@CONFIG@@", config_path)
    .to_string()
}

fn cmd_render(
    config_path: &Path,
    output_dir: &Path,
    check: bool,
    prune: bool,
    ci_override: Option<CiOverride>,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let cfg = load_config(config_path)?;
    let rendered = render_repository(&cfg, ci_override)?;

    if check {
        let mut drifted = Vec::new();
        let mut missing = Vec::new();
        for (rel, expected) in &rendered {
            let full = output_dir.join(rel);
            match fs::read_to_string(&full) {
                Ok(actual) if actual == *expected => {}
                Ok(_) => drifted.push(rel.clone()),
                Err(_) => missing.push(rel.clone()),
            }
        }
        let stale = find_stale_managed_files(output_dir, &rendered);
        let ok = drifted.is_empty() && missing.is_empty() && stale.is_empty();
        if json {
            let out = serde_json::json!({
                "ok": ok,
                "output": output_dir.display().to_string(),
                "missing": missing,
                "drifted": drifted,
                "stale": stale,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else if ok {
            println!(
                "No drift detected in {} ({} managed files match).",
                output_dir.display(),
                rendered.len()
            );
        } else {
            eprintln!("Drift detected in {}:", output_dir.display());
            for f in &missing {
                eprintln!("  missing: {f}");
            }
            for f in &drifted {
                eprintln!("  drifted: {f}");
            }
            for f in &stale {
                eprintln!("  stale:   {f}");
            }
        }
        return if ok {
            Ok(())
        } else {
            Err("platform render drift check failed".into())
        };
    }

    let stale = if prune {
        find_stale_managed_files(output_dir, &rendered)
    } else {
        Vec::new()
    };

    let mut written = 0usize;
    let mut unchanged = 0usize;
    for rel in rendered.keys() {
        ensure_no_symlink_on_path(output_dir, rel)?;
    }
    for (rel, content) in &rendered {
        let full = output_dir.join(rel);
        if let Ok(existing) = fs::read_to_string(&full)
            && existing == *content
        {
            unchanged += 1;
            continue;
        }
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, content)?;
        written += 1;
    }

    for rel in &stale {
        let full = output_dir.join(rel);
        if full.exists() {
            let _ = fs::remove_file(&full);
        }
    }

    if json {
        let out = serde_json::json!({
            "output": output_dir.display().to_string(),
            "engine": cfg.spec.gitops.engine,
            "totalFiles": rendered.len(),
            "written": written,
            "unchanged": unchanged,
            "pruned": stale.len(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Rendered {} platform files to {} (engine={}, written={}, unchanged={}, pruned={}).",
            rendered.len(),
            output_dir.display(),
            cfg.spec.gitops.engine.as_str(),
            written,
            unchanged,
            stale.len()
        );
    }
    Ok(())
}

fn find_stale_managed_files(output_dir: &Path, rendered: &BTreeMap<String, String>) -> Vec<String> {
    let lock_path = output_dir.join(LOCK_FILE_NAME);
    let Ok(raw) = fs::read_to_string(&lock_path) else {
        return Vec::new();
    };
    let Ok(lock) = serde_json::from_str::<PlatformLock>(&raw) else {
        return Vec::new();
    };
    lock.files
        .keys()
        .filter(|path| is_confined_relative_path(path))
        .filter(|path| ensure_no_symlink_on_path(output_dir, path).is_ok())
        .filter(|path| !rendered.contains_key(*path) && output_dir.join(path).exists())
        .cloned()
        .collect()
}

fn cmd_diff(
    config_path: &Path,
    output_dir: &Path,
    to_version: Option<&str>,
    target: Option<&str>,
    exit_code: bool,
) -> Result<(), Box<dyn Error>> {
    let cfg = load_config(config_path)?;
    let (left, right) = if let Some(ver) = to_version {
        let current = render_repository(&cfg, None)?;
        let mut upgraded = cfg.clone();
        apply_version_upgrade(&mut upgraded, ver, target)?;
        let next = render_repository(&upgraded, None)?;
        (current, next)
    } else {
        let next = render_repository(&cfg, None)?;
        let mut current = BTreeMap::new();
        for rel in next.keys() {
            if let Ok(content) = fs::read_to_string(output_dir.join(rel)) {
                current.insert(rel.clone(), content);
            }
        }
        for rel in find_stale_managed_files(output_dir, &next) {
            if let Ok(content) = fs::read_to_string(output_dir.join(&rel)) {
                current.insert(rel, content);
            }
        }
        (current, next)
    };

    let diffs = compute_tree_diff(&left, &right);
    if diffs.is_empty() {
        println!("No differences.");
        return Ok(());
    }
    for entry in &diffs {
        print!("{entry}");
    }
    if exit_code {
        Err(format!("{} file(s) differ", diffs.len()).into())
    } else {
        Ok(())
    }
}

struct VersionChange {
    target: String,
    from: String,
    to: String,
}

fn apply_version_upgrade(
    cfg: &mut PlatformConfig,
    to_version: &str,
    target_filter: Option<&str>,
) -> Result<Vec<VersionChange>, Box<dyn Error>> {
    if lookup_catalog(to_version).is_none() {
        return Err(format!(
            "unknown catalog version '{to_version}'; run 'tachyk platform catalog' to list versions"
        )
        .into());
    }
    let mut changes = Vec::new();
    match target_filter {
        Some(name) => {
            let Some(t) = cfg.spec.targets.iter_mut().find(|t| t.name == name) else {
                return Err(format!("target '{name}' not found in configuration").into());
            };
            let prev = t
                .package_version
                .clone()
                .unwrap_or_else(|| cfg.spec.defaults.package_version.clone());
            if prev != to_version {
                t.package_version = Some(to_version.to_string());
                changes.push(VersionChange {
                    target: name.to_string(),
                    from: prev,
                    to: to_version.to_string(),
                });
            }
        }
        None => {
            if cfg.spec.defaults.package_version != to_version {
                cfg.spec.defaults.package_version = to_version.to_string();
            }
            for t in &mut cfg.spec.targets {
                let prev = t
                    .package_version
                    .clone()
                    .unwrap_or_else(|| cfg.spec.defaults.package_version.clone());
                if prev != to_version {
                    t.package_version = Some(to_version.to_string());
                    changes.push(VersionChange {
                        target: t.name.clone(),
                        from: prev,
                        to: to_version.to_string(),
                    });
                }
            }
        }
    }
    Ok(changes)
}

fn cmd_upgrade(
    config_path: &Path,
    output_dir: Option<&Path>,
    to_version: &str,
    target: Option<&str>,
    dry_run: bool,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let original = load_config(config_path)?;
    let before = render_repository(&original, None)?;
    let mut upgraded = original.clone();
    let changes = apply_version_upgrade(&mut upgraded, to_version, target)?;
    let after = render_repository(&upgraded, None)?;
    let diffs = compute_tree_diff(&before, &after);

    if !dry_run && !changes.is_empty() {
        let serialized = if config_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            format!("{}\n", serde_json::to_string_pretty(&upgraded)?)
        } else {
            serde_saphyr::to_string(&upgraded)?
        };
        fs::write(config_path, serialized)?;
        if let Some(dir) = output_dir {
            cmd_render(config_path, dir, false, true, None, false)?;
        }
    }

    if json {
        let summary: Vec<_> = changes
            .iter()
            .map(|c| serde_json::json!({ "target": c.target, "from": c.from, "to": c.to }))
            .collect();
        let out = serde_json::json!({
            "dryRun": dry_run,
            "toVersion": to_version,
            "changes": summary,
            "changedFiles": diffs.len(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if changes.is_empty() {
        println!("All selected targets are already pinned to packageVersion {to_version}.");
    } else {
        let verb = if dry_run {
            "Planned upgrade"
        } else {
            "Upgraded"
        };
        println!(
            "{verb} ({} target(s), {} rendered file(s) changed):",
            changes.len(),
            diffs.len()
        );
        for c in &changes {
            println!("  {}: {} -> {}", c.target, c.from, c.to);
        }
        if dry_run {
            for d in &diffs {
                print!("{d}");
            }
        }
    }
    Ok(())
}

fn compute_tree_diff(
    left: &BTreeMap<String, String>,
    right: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut keys = BTreeSet::new();
    keys.extend(left.keys().cloned());
    keys.extend(right.keys().cloned());

    let mut out = Vec::new();
    for key in keys {
        match (left.get(&key), right.get(&key)) {
            (Some(a), Some(b)) if a == b => {}
            (None, Some(b)) => {
                let mut block = format!("--- /dev/null\n+++ b/{key}\n");
                for line in b.lines().take(40) {
                    block.push_str(&format!("+{line}\n"));
                }
                if b.lines().count() > 40 {
                    block.push_str(&format!("+... ({} more lines)\n", b.lines().count() - 40));
                }
                out.push(block);
            }
            (Some(a), None) => {
                let mut block = format!("--- a/{key}\n+++ /dev/null\n");
                for line in a.lines().take(40) {
                    block.push_str(&format!("-{line}\n"));
                }
                out.push(block);
            }
            (Some(a), Some(b)) => {
                let mut block = format!("--- a/{key}\n+++ b/{key}\n");
                let a_lines: Vec<&str> = a.lines().collect();
                let b_lines: Vec<&str> = b.lines().collect();
                let max_len = a_lines.len().max(b_lines.len());
                for i in 0..max_len {
                    let al = a_lines.get(i).copied();
                    let bl = b_lines.get(i).copied();
                    if al != bl {
                        if let Some(l) = al {
                            block.push_str(&format!("-{l}\n"));
                        }
                        if let Some(l) = bl {
                            block.push_str(&format!("+{l}\n"));
                        }
                    }
                }
                out.push(block);
            }
            (None, None) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn published_json_schema_is_valid_json_draft_2020_12() {
        let v: serde_json::Value =
            serde_json::from_str(PLATFORM_SCHEMA_JSON).expect("schema must be valid JSON");
        assert_eq!(v["$schema"], "https://json-schema.org/draft/2020-12/schema");
        assert_eq!(v["properties"]["apiVersion"]["const"], API_VERSION);
        assert_eq!(v["properties"]["kind"]["const"], KIND);
    }

    #[test]
    fn init_validate_render_and_drift_check_argocd() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("tachyk-platform.yaml");
        let out_dir = dir.path().join("gitops");

        cmd_init(
            &cfg_path,
            "acme-fleet",
            GitOpsEngine::Argocd,
            "production",
            "https://github.com/acme/gitops.git",
            "1.1.0",
            true,
            Some("staging"),
            false,
        )
        .unwrap();

        let cfg = load_config(&cfg_path).unwrap();
        assert!(validate_config(&cfg).is_empty());
        assert_eq!(cfg.spec.targets.len(), 2);
        assert_eq!(cfg.spec.targets[1].kind, TargetKind::Cell);

        cmd_render(
            &cfg_path,
            &out_dir,
            false,
            true,
            Some(CiOverride::All),
            false,
        )
        .unwrap();
        assert!(out_dir.join("argocd/root-applicationset.yaml").is_file());
        assert!(
            out_dir
                .join("targets/production/argocd/app-monitoring.yaml")
                .is_file()
        );
        assert!(
            out_dir
                .join("targets/production/argocd/app-backups.yaml")
                .is_file()
        );
        assert!(
            out_dir
                .join("targets/staging-cell/manifests/gateway/gatewayclass.yaml")
                .is_file()
        );
        assert!(
            out_dir
                .join("targets/production/manifests/dashboards/dashboard-raft-io-uring-wal.yaml")
                .is_file()
        );
        assert!(
            out_dir
                .join(".github/workflows/platform-validate.yml")
                .is_file()
        );
        assert!(
            out_dir
                .join(".github/workflows/platform-upgrade-pr.yml")
                .is_file()
        );
        assert!(out_dir.join(".gitlab-ci.yml").is_file());

        cmd_render(
            &cfg_path,
            &out_dir,
            true,
            false,
            Some(CiOverride::All),
            false,
        )
        .unwrap();

        fs::write(out_dir.join("README.md"), "tampered\n").unwrap();
        assert!(
            cmd_render(
                &cfg_path,
                &out_dir,
                true,
                false,
                Some(CiOverride::All),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn flux_render_and_per_cell_version_upgrade() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("tachyk-platform.yaml");
        let out_dir = dir.path().join("flux-gitops");

        cmd_init(
            &cfg_path,
            "flux-fleet",
            GitOpsEngine::Flux,
            "prod",
            "https://github.com/acme/flux-gitops.git",
            "1.0.0",
            false,
            Some("dev"),
            false,
        )
        .unwrap();

        cmd_render(&cfg_path, &out_dir, false, true, None, false).unwrap();
        assert!(out_dir.join("flux/gitrepository.yaml").is_file());
        let prod_mon =
            fs::read_to_string(out_dir.join("targets/prod/flux/monitoring-helmrelease.yaml"))
                .unwrap();
        assert!(prod_mon.contains("version: '95.0.0'"));

        cmd_upgrade(
            &cfg_path,
            Some(&out_dir),
            "1.1.0",
            Some("dev-cell"),
            false,
            false,
        )
        .unwrap();

        let prod_after =
            fs::read_to_string(out_dir.join("targets/prod/flux/monitoring-helmrelease.yaml"))
                .unwrap();
        let cell_after =
            fs::read_to_string(out_dir.join("targets/dev-cell/flux/monitoring-helmrelease.yaml"))
                .unwrap();
        assert!(prod_after.contains("version: '95.0.0'"));
        assert!(cell_after.contains("version: '96.11.0'"));
    }

    #[test]
    fn validation_rejects_unknown_version_and_bad_cell_name() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("bad.yaml");
        cmd_init(
            &cfg_path,
            "good-name",
            GitOpsEngine::Argocd,
            "prod",
            "https://github.com/acme/repo.git",
            "1.1.0",
            false,
            None,
            false,
        )
        .unwrap();
        let mut cfg = load_config(&cfg_path).unwrap();
        cfg.spec.defaults.package_version = "9.9.9".into();
        cfg.spec.targets[0].cell_name = Some("bad".into());
        let errs = validate_config(&cfg);
        assert!(errs.iter().any(|e| e.contains("9.9.9")));
        assert!(errs.iter().any(|e| e.contains("cellName is only valid")));
    }

    #[test]
    fn every_rendered_yaml_file_parses_cleanly_for_argocd_and_flux() {
        for engine in [GitOpsEngine::Argocd, GitOpsEngine::Flux] {
            let dir = tempdir().unwrap();
            let cfg_path = dir.path().join("cfg.yaml");
            cmd_init(
                &cfg_path,
                "yaml-check",
                engine,
                "production",
                "https://github.com/acme/repo.git",
                "1.1.0",
                true,
                Some("staging"),
                false,
            )
            .unwrap();
            let cfg = load_config(&cfg_path).unwrap();
            let files = render_repository(&cfg, Some(CiOverride::All)).unwrap();
            for (path, content) in &files {
                if path.ends_with(".yaml") || path.ends_with(".yml") {
                    let docs: Vec<serde_json::Value> = serde_saphyr::from_multiple(content)
                        .unwrap_or_else(|e| {
                            panic!("invalid YAML in {path} ({engine:?}): {e}\n{content}")
                        });
                    assert!(!docs.is_empty(), "empty YAML document in {path}");
                }
            }
        }
    }

    #[test]
    fn generated_ci_matches_templates_and_is_hardened() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("tachyk-platform.yaml");
        cmd_init(
            &cfg_path,
            "ci-check",
            GitOpsEngine::Argocd,
            "production",
            "https://github.com/acme/repo.git",
            "1.1.0",
            false,
            None,
            false,
        )
        .unwrap();
        let cfg = load_config(&cfg_path).unwrap();
        let files = render_repository(&cfg, Some(CiOverride::All)).unwrap();
        for (rendered, template) in [
            (
                ".github/workflows/platform-validate.yml",
                "templates/ci/platform-validate.yml",
            ),
            (
                ".github/workflows/platform-upgrade-pr.yml",
                "templates/ci/platform-upgrade-pr.yml",
            ),
            (
                ".gitlab-ci.yml",
                "templates/ci/gitlab/platform-gitlab-ci.yml",
            ),
        ] {
            let expected = fs::read_to_string(root.join(template)).unwrap();
            assert_eq!(
                &files[rendered], &expected,
                "{rendered} differs from {template}"
            );
        }
        let upgrade = &files[".github/workflows/platform-upgrade-pr.yml"];
        assert!(upgrade.contains("tachyk platform catalog --latest"));
        assert!(!upgrade.contains("sed "));
        assert!(!upgrade.contains("${{ inputs.target }}\" ]"));
        assert!(upgrade.contains("TARGET: ${{ inputs.target }}"));
        for wf in [&files[".github/workflows/platform-validate.yml"], upgrade] {
            assert!(wf.contains("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"));
            assert!(!wf.contains("pull_request_target"));
        }
        let validate = &files[".github/workflows/platform-validate.yml"];
        assert!(validate.contains("github.event_name == 'pull_request' && '\"ubuntu-latest\"'"));
        assert!(validate.contains("persist-credentials: false"));
        assert!(validate.contains("contents: read"));
    }

    #[test]
    fn validation_rejects_unsafe_ci_paths_and_runner_labels() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("cfg.yaml");
        cmd_init(
            &cfg_path,
            "ci-check",
            GitOpsEngine::Flux,
            "production",
            "https://github.com/acme/repo.git",
            "1.1.0",
            false,
            None,
            false,
        )
        .unwrap();
        let mut cfg = load_config(&cfg_path).unwrap();
        cfg.spec.ci.config_path = "cfg.yaml; curl evil".into();
        cfg.spec.ci.runner = vec!["self-hosted\"] , \"x".into()];
        cfg.spec.gitops.branch = "main]\n  evil:".into();
        let errs = validate_config(&cfg);
        assert!(errs.iter().any(|e| e.contains("configPath")));
        assert!(errs.iter().any(|e| e.contains("runner label")));
        assert!(errs.iter().any(|e| e.contains("gitops.branch")));
    }

    fn init_cfg(dir: &std::path::Path) -> (std::path::PathBuf, PlatformConfig) {
        let cfg_path = dir.join("tachyk-platform.yaml");
        cmd_init(
            &cfg_path,
            "sec-check",
            GitOpsEngine::Argocd,
            "production",
            "https://github.com/acme/repo.git",
            "1.0.0",
            false,
            None,
            false,
        )
        .unwrap();
        let cfg = load_config(&cfg_path).unwrap();
        (cfg_path, cfg)
    }

    #[test]
    fn rejects_yaml_injection_and_path_escape_in_configuration() {
        let dir = tempdir().unwrap();
        let (_, base) = init_cfg(dir.path());
        assert!(
            validate_config(&base).is_empty(),
            "{:?}",
            validate_config(&base)
        );

        let mut cfg = base.clone();
        cfg.spec.gitops.repo_url = "https://github.com/acme/repo.git'\n    - '*'\n  clusterResourceWhitelist:\n    - group: '*'"
            .into();
        assert!(validate_config(&cfg).iter().any(|e| e.contains("repoUrl")));

        let mut cfg = base.clone();
        cfg.spec.gitops.path_prefix = "../../outside".into();
        assert!(
            validate_config(&cfg)
                .iter()
                .any(|e| e.contains("pathPrefix"))
        );

        let mut cfg = base.clone();
        cfg.spec.targets[0].destination_server =
            "https://kubernetes.default.svc\n  syncPolicy: null".into();
        assert!(
            validate_config(&cfg)
                .iter()
                .any(|e| e.contains("destinationServer"))
        );

        let mut cfg = base.clone();
        cfg.spec.defaults.components.monitoring.retention = "15d'\n  extra: true".into();
        assert!(
            validate_config(&cfg)
                .iter()
                .any(|e| e.contains("monitoring.retention"))
        );

        let mut cfg = base.clone();
        cfg.spec.defaults.components.monitoring.grafana_hostname = "g.example.com'\n---".into();
        assert!(
            validate_config(&cfg)
                .iter()
                .any(|e| e.contains("grafanaHostname"))
        );

        let mut cfg = base.clone();
        cfg.spec.defaults.gateway.acme.enabled = true;
        cfg.spec.defaults.gateway.acme.email = "a@example.com'\n  evil: true".into();
        assert!(
            validate_config(&cfg)
                .iter()
                .any(|e| e.contains("acme.email"))
        );

        let mut cfg = base.clone();
        cfg.spec.defaults.components.backups.enabled = true;
        cfg.spec.defaults.components.backups.bucket = "b\n      evil: true".into();
        assert!(
            validate_config(&cfg)
                .iter()
                .any(|e| e.contains("backups.bucket"))
        );
        cfg.spec.defaults.components.backups.bucket = "tachyk-backups".into();
        cfg.spec.defaults.components.backups.schedule = "0 2 * * '\n*".into();
        assert!(
            validate_config(&cfg)
                .iter()
                .any(|e| e.contains("backups.schedule"))
        );
    }

    #[test]
    fn render_refuses_symlinked_outputs_and_prune_ignores_escaping_lock_paths() {
        let dir = tempdir().unwrap();
        let (cfg_path, _) = init_cfg(dir.path());
        let out = dir.path().join("out");
        fs::create_dir_all(&out).unwrap();
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "keep\n").unwrap();

        // A symlinked rendered file must not be overwritten through the link.
        std::os::unix::fs::symlink(&outside, out.join("README.md")).unwrap();
        let err = cmd_render(&cfg_path, &out, false, false, None, false).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep\n");
        fs::remove_file(out.join("README.md")).unwrap();

        cmd_render(&cfg_path, &out, false, false, None, false).unwrap();

        // A tampered lock file listing paths outside the output directory must not delete them.
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, "keep\n").unwrap();
        let lock_path = out.join(LOCK_FILE_NAME);
        let mut lock: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        let files = lock["files"].as_object_mut().unwrap();
        files.insert(
            "../victim.txt".into(),
            serde_json::Value::String("x".into()),
        );
        files.insert(
            victim.to_string_lossy().to_string(),
            serde_json::Value::String("x".into()),
        );
        fs::write(&lock_path, serde_json::to_string(&lock).unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, out.join("stale-link")).unwrap();
        let mut lock: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        lock["files"]
            .as_object_mut()
            .unwrap()
            .insert("stale-link".into(), serde_json::Value::String("x".into()));
        fs::write(&lock_path, serde_json::to_string(&lock).unwrap()).unwrap();

        cmd_render(&cfg_path, &out, false, true, None, false).unwrap();
        assert!(
            victim.exists(),
            "prune deleted a file outside the output directory"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep\n");
        assert!(fs::symlink_metadata(out.join("stale-link")).is_ok());
    }
}
