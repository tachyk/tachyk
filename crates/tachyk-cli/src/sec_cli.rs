use base64::Engine as _;
use clap::Subcommand;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tachyk_api::{Client, Endpoint, Server, ServerSecurity};
use tachyk_compat::{K8sResource, parse_k8s_yaml};
use tachyk_security::{
    CLUSTER_CA_ROTATION_NODES_PREFIX, CLUSTER_CA_ROTATION_STATE_KEY, CaRotationPhase,
    CaRotationState, CipherSuite, NodeCaStatus, PolicyRule, RbacEngine, Role, RoleBinding,
    SecretsEncryptor, Verb, build_client_tls_config, build_server_tls_config,
    cell_ca_rotation_nodes_prefix, cell_ca_rotation_state_key, complete_ca_rotation,
    generate_random_key, init_cluster_certs, init_cluster_certs_with_sans,
    inspect_ca_rotation_status, issue_client_cert, load_local_rotation_state, prepare_ca_rotation,
    reissue_ca_rotation_leafs, write_key_file_0600,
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
        /// Extra IP SAN(s) to include in server.crt (in addition to loopback, 10.96.0.1, and the detected host IP).
        #[arg(long = "extra-san-ip")]
        extra_san_ips: Vec<IpAddr>,
        /// Extra DNS SAN(s) to include in server.crt.
        #[arg(long = "extra-san-dns")]
        extra_san_dns: Vec<String>,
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
    /// Two-phase zero-downtime rotation of the cluster or per-Cell Root CA.
    RotateCa {
        #[command(subcommand)]
        cmd: RotateCaCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum RotateCaCmd {
    /// Phase 1: generate a new CA, publish old+new trust bundle, reissue leaf certs, and hot-reload.
    Start {
        /// PKI directory containing ca.crt and ca.key (default: <data-dir>/pki or Cell PKI).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Rotate the dedicated CA of a named Cell instead of the cluster CA.
        #[arg(long)]
        cell: Option<String>,
        /// Extra IP SAN(s) to include when reissuing server.crt.
        #[arg(long = "extra-san-ip")]
        extra_san_ips: Vec<IpAddr>,
        /// Print machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Show current CA rotation phase, active bundle fingerprints, and node/component adoption status.
    Status {
        /// PKI directory containing ca.crt and ca.key (default: <data-dir>/pki or Cell PKI).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Inspect the CA rotation status of a named Cell.
        #[arg(long)]
        cell: Option<String>,
        /// Print machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Phase 2: remove the retired CA from the trust bundle once all nodes use new-CA leafs.
    Complete {
        /// PKI directory containing ca.crt and ca.key (default: <data-dir>/pki or Cell PKI).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Complete CA rotation for a named Cell.
        #[arg(long)]
        cell: Option<String>,
        /// Force removal of the old CA even if some nodes or leafs have not reported readiness.
        #[arg(long)]
        force: bool,
        /// Print machine-readable JSON output.
        #[arg(long)]
        json: bool,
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

/// Blocks until every cluster member reports (from its in-memory TLS state) that it trusts the
/// new CA published by phase 1a. Without a reachable API server, falls back to waiting three
/// certificate poll intervals so file-watching components can pick up the dual-CA bundle.
async fn wait_for_bundle_adoption(
    client: Option<&mut Client>,
    target: &RotationTarget,
    state: &CaRotationState,
) -> Result<(), Box<dyn std::error::Error>> {
    let poll_ms: u64 = std::env::var("TACHYK_CERT_POLL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(2_000)
        .max(100);
    let Some(cli) = client else {
        tokio::time::sleep(std::time::Duration::from_millis(3 * poll_ms)).await;
        return Ok(());
    };
    if target.cell_dir.is_some() {
        // Cells do not publish per-node adoption reports; rely on the poll-interval grace period.
        tokio::time::sleep(std::time::Duration::from_millis(3 * poll_ms)).await;
        return Ok(());
    }
    let expected: Vec<String> = match cli.cluster_status().await {
        Ok(txt) if txt.contains("mode=raft") => {
            let mut ids: Vec<String> = Vec::new();
            if let Some(rest) = txt.split("node_id=").nth(1)
                && let Some(id) = rest.split_whitespace().next()
            {
                ids.push(format!("node-{id}"));
            }
            if let Some(rest) = txt.split("peers=[").nth(1)
                && let Some(list) = rest.split(']').next()
            {
                for part in list.split(',').filter(|p| !p.is_empty()) {
                    if let Some(id) = part.split(':').next() {
                        ids.push(format!("node-{id}"));
                    }
                }
            }
            ids.sort();
            ids.dedup();
            ids
        }
        _ => vec!["standalone".to_string()],
    };
    let new_fp = state.new_ca.as_ref().map(|c| c.fingerprint_sha256.clone());
    let deadline = Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let mut reports: Vec<NodeCaStatus> = Vec::new();
        if let Ok(entries) = cli.list_prefix(target.nodes_prefix.as_bytes()).await {
            for e in entries {
                if let Ok(ns) = serde_json::from_slice::<NodeCaStatus>(&e.value) {
                    reports.push(ns);
                }
            }
        }
        let pending: Vec<String> = expected
            .iter()
            .filter(|node| {
                let mine: Vec<&NodeCaStatus> =
                    reports.iter().filter(|r| &&r.node_id == node).collect();
                mine.is_empty()
                    || mine.iter().any(|r| {
                        !new_fp
                            .as_ref()
                            .is_some_and(|fp| r.bundle_fingerprints.contains(fp))
                    })
            })
            .cloned()
            .collect();
        if pending.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for nodes to load the dual-CA trust bundle (pending: {}); leaf certificates were not reissued, rerun 'tachyk cert rotate-ca status' and retry",
                pending.join(", ")
            )
            .into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

struct RotationTarget {
    ca_dir: PathBuf,
    scope: String,
    state_key: String,
    nodes_prefix: String,
    cell_dir: Option<PathBuf>,
}

fn resolve_rotation_target(
    data_dir: &Path,
    ca_dir: Option<PathBuf>,
    cell: Option<&str>,
) -> RotationTarget {
    if let Some(cell_name) = cell {
        let cell_dir = data_dir.join("cells").join(cell_name);
        let dir = ca_dir.unwrap_or_else(|| cell_dir.join("pki"));
        RotationTarget {
            ca_dir: dir,
            scope: format!("cell:{cell_name}"),
            state_key: cell_ca_rotation_state_key(cell_name),
            nodes_prefix: cell_ca_rotation_nodes_prefix(cell_name),
            cell_dir: Some(cell_dir),
        }
    } else {
        let dir = ca_dir.unwrap_or_else(|| data_dir.join("pki"));
        RotationTarget {
            ca_dir: dir,
            scope: "cluster".to_string(),
            state_key: CLUSTER_CA_ROTATION_STATE_KEY.to_string(),
            nodes_prefix: CLUSTER_CA_ROTATION_NODES_PREFIX.to_string(),
            cell_dir: None,
        }
    }
}

async fn try_connect_api_client(
    addr: Option<&str>,
    tls_opts: &ClientTlsOpts,
) -> Result<Option<Client>, Box<dyn std::error::Error>> {
    let Some(raw) = addr else {
        return Ok(None);
    };
    let ep = Endpoint::parse(raw)?;
    let client = tls_opts
        .connect(&ep)
        .await
        .map_err(|e| format!("cannot connect to {raw} for CA rotation: {e}"))?;
    Ok(Some(client))
}

async fn load_rotation_state_from_backend(
    client: Option<&mut Client>,
    data_dir: &Path,
    target: &RotationTarget,
) -> Result<CaRotationState, Box<dyn std::error::Error>> {
    let mut state: Option<CaRotationState> = None;
    let mut node_statuses: Vec<NodeCaStatus> = Vec::new();

    if let Some(cli) = client {
        if let Ok(Some(entry)) = cli.get(target.state_key.as_bytes()).await
            && let Ok(parsed) = serde_json::from_slice::<CaRotationState>(&entry.value)
        {
            state = Some(parsed);
        }
        if let Ok(entries) = cli.list_prefix(target.nodes_prefix.as_bytes()).await {
            for e in entries {
                if let Ok(ns) = serde_json::from_slice::<NodeCaStatus>(&e.value) {
                    node_statuses.push(ns);
                }
            }
        }
    } else if target.cell_dir.is_none()
        && data_dir.is_dir()
        && let Ok(store) = Store::open(data_dir, StoreConfig::default())
    {
        if let Some(entry) = store.get(target.state_key.as_bytes())
            && let Ok(parsed) = serde_json::from_slice::<CaRotationState>(&entry.value)
        {
            state = Some(parsed);
        }
        for e in store.list_prefix(target.nodes_prefix.as_bytes()) {
            if let Ok(ns) = serde_json::from_slice::<NodeCaStatus>(&e.value) {
                node_statuses.push(ns);
            }
        }
    }

    let mut resolved = match state {
        Some(s) => s,
        None => load_local_rotation_state(&target.ca_dir)?
            .unwrap_or_else(|| CaRotationState::idle(&target.scope)),
    };
    if !node_statuses.is_empty() {
        resolved.merge_node_statuses(node_statuses);
    }
    Ok(resolved)
}

async fn persist_rotation_state_to_backend(
    client: Option<&mut Client>,
    data_dir: &Path,
    target: &RotationTarget,
    state: &CaRotationState,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = serde_json::to_vec(state)?;
    if let Some(cli) = client {
        cli.put(target.state_key.as_bytes(), &bytes, true).await?;
        return Ok(());
    }
    if target.cell_dir.is_none()
        && data_dir.is_dir()
        && let Ok(store) = Store::open(data_dir, StoreConfig::default())
    {
        store.put(target.state_key.as_bytes().to_vec(), bytes)?;
    }
    Ok(())
}

fn refresh_cell_kubeconfig_if_applicable(
    target: &RotationTarget,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(ref cell_dir) = target.cell_dir
        && cell_dir.is_dir()
    {
        let meta = tachyk_compat::cell::read_cell_metadata(cell_dir)?;
        tachyk_compat::cell::write_cell_kubeconfig_from_disk(cell_dir, &meta)?;
    }
    Ok(())
}

pub async fn run_cert_cmd(
    cmd: CertCmd,
    data_dir: &Path,
    addr: Option<&str>,
    tls_opts: &ClientTlsOpts,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        CertCmd::Init {
            out,
            extra_san_ips,
            extra_san_dns,
        } => {
            init_cluster_certs_with_sans(&out, &extra_san_ips, &extra_san_dns)?;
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
        CertCmd::RotateCa { cmd } => match cmd {
            RotateCaCmd::Start {
                ca_dir,
                cell,
                extra_san_ips,
                json,
            } => {
                if let Some(name) = cell.as_deref() {
                    tachyk_compat::cell::validate_cell_name(name)?;
                }
                let target = resolve_rotation_target(data_dir, ca_dir, cell.as_deref());
                // Connect before mutating ca_dir so we can replicate state over the established session.
                let mut client = try_connect_api_client(addr, tls_opts).await?;
                let existing =
                    load_rotation_state_from_backend(client.as_mut(), data_dir, &target).await?;
                let existing_opt =
                    if existing.phase == CaRotationPhase::Idle && existing.generation == 0 {
                        None
                    } else {
                        Some(&existing)
                    };
                // Resume a phase 1 that published the dual-CA bundle but stopped before leaf
                // reissuance (for example after an adoption timeout) instead of failing.
                let resuming = existing.phase == CaRotationPhase::Prepared
                    && target.ca_dir.join("ca-new.key").is_file()
                    && inspect_ca_rotation_status(&target.ca_dir, &existing)?
                        .local_leafs
                        .iter()
                        .any(|l| !l.signed_by_new_ca);
                let state = if resuming {
                    existing.clone()
                } else {
                    prepare_ca_rotation(&target.ca_dir, &target.scope, existing_opt)?
                };
                persist_rotation_state_to_backend(client.as_mut(), data_dir, &target, &state)
                    .await?;
                // Wait until every live node has loaded the dual-CA bundle before any leaf
                // certificate signed by the new CA is written; otherwise a node that already
                // presents a new-CA leaf would be rejected by peers still trusting only the old CA.
                wait_for_bundle_adoption(client.as_mut(), &target, &state).await?;
                reissue_ca_rotation_leafs(&target.ca_dir, &extra_san_ips)?;
                refresh_cell_kubeconfig_if_applicable(&target)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&state)?);
                } else {
                    println!(
                        "CA rotation phase 1 (prepared) started for scope={} generation={}",
                        state.scope, state.generation
                    );
                    if let Some(ref old_ca) = state.old_ca {
                        println!("  old_ca: {}", old_ca.fingerprint_sha256);
                    }
                    if let Some(ref new_ca) = state.new_ca {
                        println!("  new_ca: {}", new_ca.fingerprint_sha256);
                    }
                    println!(
                        "  trust_bundle: {} CA certificate(s) active in {}",
                        state.active_bundle_fingerprints.len(),
                        target.ca_dir.join("ca.crt").display()
                    );
                    println!(
                        "  next: refresh admin kubeconfigs with 'tachyk kubeconfig' and run 'tachyk cert rotate-ca status' before 'complete'"
                    );
                }
            }
            RotateCaCmd::Status { ca_dir, cell, json } => {
                if let Some(name) = cell.as_deref() {
                    tachyk_compat::cell::validate_cell_name(name)?;
                }
                let target = resolve_rotation_target(data_dir, ca_dir, cell.as_deref());
                let mut client = try_connect_api_client(addr, tls_opts).await?;
                let state =
                    load_rotation_state_from_backend(client.as_mut(), data_dir, &target).await?;
                let report = inspect_ca_rotation_status(&target.ca_dir, &state)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "ca_rotation scope={} phase={} generation={} ready_to_complete={}",
                        report.state.scope,
                        report.state.phase,
                        report.state.generation,
                        report.ready_to_complete
                    );
                    if let Some(ref old_ca) = report.state.old_ca {
                        println!("  old_ca: {}", old_ca.fingerprint_sha256);
                    }
                    if let Some(ref new_ca) = report.state.new_ca {
                        println!("  new_ca: {}", new_ca.fingerprint_sha256);
                    }
                    println!(
                        "  bundle_fingerprints ({}): {}",
                        report.on_disk_bundle_fingerprints.len(),
                        report.on_disk_bundle_fingerprints.join(", ")
                    );
                    for leaf in &report.local_leafs {
                        println!(
                            "  leaf {}: new_ca={} old_ca={}",
                            leaf.file, leaf.signed_by_new_ca, leaf.signed_by_old_ca
                        );
                    }
                    if report.state.nodes.is_empty() {
                        println!("  nodes: (no live node status reports recorded)");
                    } else {
                        for (k, n) in &report.state.nodes {
                            println!(
                                "  node {k}: trusts_new_ca={} using_new_leaf={} bundle_cas={}",
                                n.trusts_new_ca,
                                n.using_new_leaf,
                                n.bundle_fingerprints.len()
                            );
                        }
                    }
                    for reason in &report.blocking_reasons {
                        println!("  blocking: {reason}");
                    }
                }
            }
            RotateCaCmd::Complete {
                ca_dir,
                cell,
                force,
                json,
            } => {
                if let Some(name) = cell.as_deref() {
                    tachyk_compat::cell::validate_cell_name(name)?;
                }
                let target = resolve_rotation_target(data_dir, ca_dir, cell.as_deref());
                let mut client = try_connect_api_client(addr, tls_opts).await?;
                let state =
                    load_rotation_state_from_backend(client.as_mut(), data_dir, &target).await?;
                let completed = complete_ca_rotation(&target.ca_dir, &state, force)?;
                persist_rotation_state_to_backend(client.as_mut(), data_dir, &target, &completed)
                    .await?;
                refresh_cell_kubeconfig_if_applicable(&target)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&completed)?);
                } else {
                    println!(
                        "CA rotation phase 2 (completed) for scope={} generation={}",
                        completed.scope, completed.generation
                    );
                    println!(
                        "  active_bundle: {} CA certificate(s) in {}",
                        completed.active_bundle_fingerprints.len(),
                        target.ca_dir.join("ca.crt").display()
                    );
                    println!("  retired old CA removed from trust bundle");
                }
            }
        },
    }
    Ok(())
}

/// Renders or refreshes an admin kubeconfig using the active CA trust bundle and admin credentials.
pub fn run_kubeconfig_cmd(
    data_dir: &Path,
    ca_dir: Option<PathBuf>,
    cell: Option<String>,
    server: String,
    context: Option<String>,
    out: Option<PathBuf>,
    merge: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(cell_name) = cell {
        let cell_dir = data_dir.join("cells").join(&cell_name);
        let meta = tachyk_compat::cell::read_cell_metadata(&cell_dir)?;
        tachyk_compat::cell::write_cell_kubeconfig_from_disk(&cell_dir, &meta)?;
        let yaml = fs::read_to_string(&meta.kubeconfig_path)?;
        if let Some(out_path) = out {
            write_kubeconfig_file(&out_path, &yaml)?;
            println!("wrote refreshed Cell kubeconfig to {}", out_path.display());
        } else {
            print!("{yaml}");
        }
        return Ok(());
    }

    let pki_dir = ca_dir.unwrap_or_else(|| data_dir.join("pki"));
    let ca_pem = fs::read_to_string(pki_dir.join("ca.crt"))?;
    let cert_pem = fs::read_to_string(pki_dir.join("admin.crt"))?;
    let key_pem = fs::read_to_string(pki_dir.join("admin.key"))?;

    let ctx_name = context.unwrap_or_else(|| "tachyk".to_string());
    let user_name = format!("{ctx_name}-admin");
    let ca_b64 = base64::engine::general_purpose::STANDARD.encode(ca_pem.as_bytes());
    let cert_b64 = base64::engine::general_purpose::STANDARD.encode(cert_pem.as_bytes());
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(key_pem.as_bytes());

    if merge {
        let target = out.ok_or("--merge requires --out <path>")?;
        let mut root = if target.is_file() {
            let raw = fs::read_to_string(&target)?;
            if raw.trim().is_empty() {
                serde_json::Map::new()
            } else {
                match serde_saphyr::from_str::<serde_json::Value>(&raw)? {
                    serde_json::Value::Object(m) => m,
                    _ => serde_json::Map::new(),
                }
            }
        } else {
            serde_json::Map::new()
        };
        root.entry("apiVersion".to_string())
            .or_insert_with(|| serde_json::json!("v1"));
        root.entry("kind".to_string())
            .or_insert_with(|| serde_json::json!("Config"));

        let upsert = |arr: &mut Vec<serde_json::Value>, name: &str, val: serde_json::Value| {
            if let Some(pos) = arr
                .iter()
                .position(|v| v.get("name").and_then(serde_json::Value::as_str) == Some(name))
            {
                arr[pos] = val;
            } else {
                arr.push(val);
            }
        };

        let mut clusters = match root.remove("clusters") {
            Some(serde_json::Value::Array(a)) => a,
            _ => Vec::new(),
        };
        upsert(
            &mut clusters,
            &ctx_name,
            serde_json::json!({
                "name": ctx_name,
                "cluster": {
                    "server": server,
                    "certificate-authority-data": ca_b64,
                }
            }),
        );
        root.insert("clusters".to_string(), serde_json::Value::Array(clusters));

        let mut users = match root.remove("users") {
            Some(serde_json::Value::Array(a)) => a,
            _ => Vec::new(),
        };
        upsert(
            &mut users,
            &user_name,
            serde_json::json!({
                "name": user_name,
                "user": {
                    "client-certificate-data": cert_b64,
                    "client-key-data": key_b64,
                }
            }),
        );
        root.insert("users".to_string(), serde_json::Value::Array(users));

        let mut contexts = match root.remove("contexts") {
            Some(serde_json::Value::Array(a)) => a,
            _ => Vec::new(),
        };
        upsert(
            &mut contexts,
            &ctx_name,
            serde_json::json!({
                "name": ctx_name,
                "context": {
                    "cluster": ctx_name,
                    "user": user_name,
                }
            }),
        );
        root.insert("contexts".to_string(), serde_json::Value::Array(contexts));
        root.insert(
            "current-context".to_string(),
            serde_json::Value::String(ctx_name),
        );

        let yaml = serde_saphyr::to_string(&serde_json::Value::Object(root))?;
        write_kubeconfig_file(&target, &yaml)?;
        println!("updated kubeconfig context in {}", target.display());
        return Ok(());
    }

    let doc = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{
            "name": ctx_name,
            "cluster": {
                "server": server,
                "certificate-authority-data": ca_b64,
            }
        }],
        "users": [{
            "name": user_name,
            "user": {
                "client-certificate-data": cert_b64,
                "client-key-data": key_b64,
            }
        }],
        "contexts": [{
            "name": ctx_name,
            "context": {
                "cluster": ctx_name,
                "user": user_name,
            }
        }],
        "current-context": ctx_name,
    });
    let yaml = serde_saphyr::to_string(&doc)?;
    if let Some(out_path) = out {
        write_kubeconfig_file(&out_path, &yaml)?;
        println!("wrote kubeconfig to {}", out_path.display());
    } else {
        print!("{yaml}");
    }
    Ok(())
}

fn write_kubeconfig_file(path: &Path, yaml: &str) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.kc.{}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(yaml.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)?;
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
