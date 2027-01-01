#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod agent_cli;
mod autoscaler_cli;
mod backup_cli;
mod cell_cli;
mod dev_cli;
mod doctor_baseline;
mod doctor_cli;
mod doctor_hardening;
mod doctor_security;
mod dr_cli;
mod failure_domain;
mod maintenance;
mod migrate_cli;
mod net_cli;
mod platform_cli;
mod playground_cli;
mod raft_cli;
mod redact;
mod rollback_cli;
mod sched_cli;
mod sec_cli;
mod secret_input;
mod support_bundle;
mod tenant_cli;
mod upgrade;
mod upgrade_preflight;
mod verify_cli;

use bytes::Bytes;
use clap::{Parser, Subcommand};
use sched_cli::{DeployCmd, NodeCmd, PodCmd};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Instant;
use tachyk_api::{Client, Endpoint, Server, ServerSecurity};
use tachyk_scheduler::{DeploymentReconciler, ReconcilerConfig, Scheduler, SchedulerConfig};
use tachyk_store::{Store, StoreConfig, WatchEventKind};

#[derive(Parser, Debug)]
#[command(
    name = "tachyk",
    version,
    about = "tachyk — in-memory container orchestrator CLI (State-Store, Async WAL & Binary Low-Latency API)"
)]
struct Cli {
    /// Directory storing WAL and snapshot files (used for local mode and \`serve\`).
    #[arg(
        long,
        env = "TACHYK_DATA_DIR",
        default_value = "./.tachyk-data",
        global = true
    )]
    data_dir: PathBuf,

    /// Remote tachyk daemon endpoint (e.g. \`127.0.0.1:7443\` or \`unix:///tmp/tachyk.sock\`).
    #[arg(long, env = "TACHYK_ADDR", global = true)]
    addr: Option<String>,

    /// Cluster CA PEM file for client mTLS connections.
    #[arg(long, env = "TACHYK_TLS_CA", global = true)]
    tls_ca: Option<PathBuf>,

    /// Certificate PEM file for mTLS (server cert on `serve`, client cert on client commands).
    #[arg(long, env = "TACHYK_TLS_CERT", global = true)]
    tls_cert: Option<PathBuf>,

    /// Private key PEM file for mTLS (server key on `serve`, client key on client commands).
    #[arg(long, env = "TACHYK_TLS_KEY", global = true)]
    tls_key: Option<PathBuf>,

    /// TLS SNI server name (default: localhost).
    #[arg(long, default_value = "localhost", global = true)]
    tls_server_name: String,

    /// Storage for long-lived key material: auto, memfd-secret, or mmap (default: auto).
    /// `auto` keeps keys in `memfd_secret(2)` pages removed from the kernel direct map when
    /// the kernel supports it, and falls back to `mlock`ed anonymous memory excluded from
    /// core dumps otherwise.
    #[arg(long, global = true, value_name = "MODE")]
    secret_memory: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Args, Debug)]
struct OidcServeArgs {
    /// OpenID Connect issuer URL for kubectl/API SSO JWT authentication (e.g. Entra ID, Okta, Keycloak, GitHub).
    #[arg(long, env = "TACHYK_OIDC_ISSUER_URL")]
    oidc_issuer_url: Option<String>,
    /// Expected OpenID Connect client ID validated against the JWT aud claim.
    #[arg(long, env = "TACHYK_OIDC_CLIENT_ID")]
    oidc_client_id: Option<String>,
    /// JWT claim mapped to the Kubernetes username (default: sub; commonly email).
    #[arg(long, env = "TACHYK_OIDC_USERNAME_CLAIM", default_value = "sub")]
    oidc_username_claim: String,
    /// Optional prefix prepended to OIDC usernames (e.g. oidc:; "-" disables prefixing).
    #[arg(long, env = "TACHYK_OIDC_USERNAME_PREFIX")]
    oidc_username_prefix: Option<String>,
    /// Optional JWT claim mapped to Kubernetes RBAC groups (string array or single string).
    #[arg(long, env = "TACHYK_OIDC_GROUPS_CLAIM")]
    oidc_groups_claim: Option<String>,
    /// Optional prefix prepended to each OIDC group name (e.g. oidc:).
    #[arg(long, env = "TACHYK_OIDC_GROUPS_PREFIX")]
    oidc_groups_prefix: Option<String>,
    /// Repeatable required JWT claim in key=value format that must match for authentication to succeed.
    #[arg(long = "oidc-required-claim", env = "TACHYK_OIDC_REQUIRED_CLAIM")]
    oidc_required_claims: Vec<String>,
    /// Optional PEM CA certificate bundle for TLS verification against the OIDC provider.
    #[arg(long, env = "TACHYK_OIDC_CA_FILE")]
    oidc_ca_file: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Run the tachyk binary API server over TCP or Unix Domain Socket.
    Serve {
        /// Listen address (e.g. 127.0.0.1:7443 or unix:///tmp/tachyk.sock).
        #[arg(long, default_value = "127.0.0.1:7443")]
        listen: String,
        /// Run the event-driven in-memory scheduler & deployment reconciler live.
        #[arg(long)]
        scheduler: bool,
        /// Wait for fdatasync durability on every scheduler binding batch.
        #[arg(long)]
        durable_bindings: bool,
        /// Disable MVCC history retention for steady-state memory benchmarks.
        #[arg(long)]
        no_history: bool,
        /// Best-effort CPU core pinning for the dedicated WAL writer thread.
        #[arg(long)]
        pin_cores: bool,
        /// Best-effort mlockall() to lock process memory in RAM (non-fatal fallback if unprivileged).
        #[arg(long)]
        mlock: bool,
        /// Enable Linux Landlock LSM self-sandboxing + PR_SET_NO_NEW_PRIVS after startup.
        #[arg(long)]
        landlock: bool,
        /// Enable Linux Seccomp-BPF syscall filtering (default-allow / deny dangerous syscalls).
        #[arg(long)]
        seccomp: bool,
        /// Mark the server process non-dumpable (PR_SET_DUMPABLE=0) to block ptrace and core dumps.
        #[arg(long)]
        no_dumpable: bool,
        /// Refuse to start if required Linux kernel security features (cgroups v2, seccomp, Landlock, openat2, KSPP sysctls) are missing.
        #[arg(long, env = "TACHYK_STRICT_KERNEL")]
        strict_kernel: bool,
        /// Apply KSPP and Kubernetes-compatible kernel hardening sysctls at startup (requires CAP_SYS_ADMIN).
        #[arg(long, env = "TACHYK_APPLY_KERNEL_SYSCTLS")]
        apply_kernel_sysctls: bool,
        /// Install the nftables default-deny inbound host firewall (requires CAP_NET_ADMIN and nft). 6443 stays open; the native API (7443), Raft (7500-7599), and WireGuard (51820/51821) ports accept only cluster peers from Raft membership and the WireGuard mesh registry.
        #[arg(long, env = "TACHYK_HOST_FIREWALL")]
        host_firewall: bool,
        /// Comma-separated SSH TCP ports allowed by --host-firewall, or "off" to block SSH (default 22).
        #[arg(long, env = "TACHYK_HOST_FIREWALL_SSH_PORTS", default_value = "22")]
        host_firewall_ssh_ports: String,
        /// NodePort range allowed by --host-firewall as START-END, or "off" to block NodePorts (default 30000-32767).
        #[arg(
            long,
            env = "TACHYK_HOST_FIREWALL_NODE_PORTS",
            default_value = "30000-32767"
        )]
        host_firewall_node_ports: String,
        /// Additional cluster peer IP addresses allowed to reach peer-only ports through --host-firewall (comma-separated).
        #[arg(long, env = "TACHYK_HOST_FIREWALL_PEERS", value_delimiter = ',')]
        host_firewall_peers: Vec<std::net::IpAddr>,
        /// Opt in to the Linux io_uring WAL backend (default off for security; pwrite+fdatasync is used by default).
        #[arg(long, env = "TACHYK_ENABLE_IO_URING")]
        enable_io_uring: bool,
        /// Legacy compatibility flag: io_uring WAL backend is now off by default.
        #[arg(long)]
        disable_io_uring: bool,
        /// Linux kernel TLS (kTLS) offload mode for API, watch fan-out, and Raft mTLS: off | auto | on (always off in FIPS builds).
        #[arg(long, env = "TACHYK_KTLS", default_value = "off")]
        ktls: String,
        /// Require mutual TLS on Raft peer connections (peers present --tls-cert/--tls-key, or --raft-mtls-client-cert/--raft-mtls-client-key, and verify peers against --tls-client-ca). Mutual TLS is also enabled automatically when these TLS options are set. Requires certificates whose SAN covers localhost and that allow both server and client authentication.
        #[arg(long, env = "TACHYK_RAFT_MTLS")]
        raft_mtls: bool,
        /// Client certificate presented on outgoing Raft peer connections when --raft-mtls is set (defaults to --tls-cert).
        #[arg(long, env = "TACHYK_RAFT_MTLS_CLIENT_CERT")]
        raft_mtls_client_cert: Option<PathBuf>,
        /// Private key for --raft-mtls-client-cert (defaults to --tls-key).
        #[arg(long, env = "TACHYK_RAFT_MTLS_CLIENT_KEY")]
        raft_mtls_client_key: Option<PathBuf>,
        /// Allow plaintext (no TLS) Raft peer RPCs on a multi-member cluster. Insecure: peer traffic, including membership changes, is unauthenticated and unencrypted. Single-node servers without peers are unaffected.
        #[arg(long, env = "TACHYK_INSECURE_RAFT_PLAINTEXT")]
        insecure_raft_plaintext: bool,
        /// Linux io_uring network receive with provided buffer rings (auto, on, or off).
        /// Default off: the dedicated-CPU A/B measurement did not show a receive-throughput gain.
        #[arg(long, env = "TACHYK_IO_URING_NET", default_value = "off")]
        io_uring_net: tachyk_api::IoUringNetMode,
        /// Raft node ID (enables multi-node HA Raft mode when set with --raft-addr).
        #[arg(long)]
        node_id: Option<u64>,
        /// TCP listen address for Raft peer-to-peer consensus RPCs (host:port).
        #[arg(long)]
        raft_addr: Option<std::net::SocketAddr>,
        /// Comma-separated Raft peers in id=host:port format (e.g. 1=127.0.0.1:7501,2=127.0.0.1:7502,3=127.0.0.1:7503).
        #[arg(long, default_value = "")]
        peers: String,
        /// Failure domain (zone, site, or rack) of this control-plane server, recorded in the Raft member metadata and as the node label topology.kubernetes.io/zone. Falls back to TACHYK_FAILURE_DOMAIN or <data-dir>/failure-domain; never queried from a cloud metadata service.
        #[arg(long, value_name = "DOMAIN")]
        failure_domain: Option<String>,

        /// Client CA PEM file to verify mTLS client certificates.
        #[arg(long)]
        tls_client_ca: Option<PathBuf>,
        /// Enable built-in in-memory RBAC enforcement (default admin + viewer roles).
        #[arg(long)]
        rbac: bool,
        /// Path to non-blocking JSONL security audit log (defaults to <data-dir>/audit.jsonl unless --no-audit-log is set).
        #[arg(long, env = "TACHYK_AUDIT_LOG")]
        audit_log: Option<PathBuf>,
        /// Disable the default-on JSONL security audit log.
        #[arg(long, env = "TACHYK_NO_AUDIT_LOG")]
        no_audit_log: bool,
        /// Maximum audit log file size in MiB before rotation.
        #[arg(long, env = "TACHYK_AUDIT_LOG_MAX_SIZE", default_value_t = tachyk_security::DEFAULT_AUDIT_MAX_SIZE_MB)]
        audit_log_max_size: u64,
        /// Maximum number of rotated audit log backup files to retain.
        #[arg(long, env = "TACHYK_AUDIT_LOG_MAX_BACKUPS", default_value_t = tachyk_security::DEFAULT_AUDIT_MAX_BACKUPS)]
        audit_log_max_backups: usize,
        /// Maximum age in days for rotated audit log backup files.
        #[arg(long, env = "TACHYK_AUDIT_LOG_MAX_AGE", default_value_t = tachyk_security::DEFAULT_AUDIT_MAX_AGE_DAYS)]
        audit_log_max_age: u64,
        /// Security audit policy level (none, metadata, request, request-response).
        #[arg(long, env = "TACHYK_AUDIT_POLICY_LEVEL", default_value = "metadata")]
        audit_policy_level: String,
        /// Cluster-wide default Pod Security Admission level (restricted, baseline, privileged).
        #[arg(
            long,
            env = "TACHYK_POD_SECURITY_DEFAULT_LEVEL",
            default_value = "restricted"
        )]
        pod_security_default_level: String,
        /// Comma-separated namespaces exempted from cluster-wide default Pod Security Admission.
        #[arg(
            long,
            env = "TACHYK_POD_SECURITY_EXEMPT_NAMESPACES",
            value_delimiter = ',',
            default_value = "kube-system,kube-public,kube-node-lease,tachyk-system"
        )]
        pod_security_exempt_namespaces: Vec<String>,
        /// Automatically apply seccompProfile.type=RuntimeDefault when a pod specifies none.
        #[arg(long, env = "TACHYK_DEFAULT_SECCOMP_RUNTIME_DEFAULT", default_value_t = true, action = clap::ArgAction::Set)]
        default_seccomp_runtime_default: bool,
        /// Automatically set hostUsers=false on non-exempt pods when supported by the kernel (auto, always, never).
        #[arg(long, env = "TACHYK_DEFAULT_USER_NAMESPACES", default_value = "auto")]
        default_user_namespaces: String,
        /// Optional HTTP/1.1 + HTTP/2 Kubernetes API compatibility shim listen address (e.g. 127.0.0.1:6443).
        #[arg(long)]
        k8s_http: Option<std::net::SocketAddr>,
        /// Deprecated and rejected by default: static bearer tokens for the K8s HTTP shim in token=subject format (comma-separated). Process arguments are readable by every local user; use --k8s-token-file or TACHYK_K8S_TOKENS.
        #[arg(long = "k8s-token", value_delimiter = ',')]
        k8s_tokens: Vec<String>,
        /// File with static bearer tokens for the K8s HTTP shim, one token=subject pair per line (mode 0600 or stricter).
        #[arg(long = "k8s-token-file", value_name = "PATH")]
        k8s_token_file: Option<PathBuf>,
        /// Accept the deprecated --k8s-token argument, which exposes the tokens in /proc/<pid>/cmdline (prints a warning).
        #[arg(long)]
        allow_insecure_token_arg: bool,
        /// Accept a token file that is readable or writable by group or others.
        #[arg(long)]
        allow_insecure_token_file_permissions: bool,
        /// Trust X-Remote-User and X-Remote-Group headers from an authenticating reverse proxy (requires --tls-cert, --tls-key, and --tls-client-ca).
        #[arg(long)]
        k8s_trust_proxy_headers: bool,
        /// Allow serving --k8s-http over cleartext HTTP or without RBAC/authentication (isolated local development and tests only).
        #[arg(long)]
        insecure_cleartext_http: bool,
        /// OpenID Connect / SSO flags, boxed so `serve` stays close in size to the other subcommands.
        #[command(flatten)]
        oidc: Box<OidcServeArgs>,
        /// Cluster-wide IPv4 pod CIDR from which per-node pod CIDRs are carved.
        #[arg(long, env = "TACHYK_CLUSTER_CIDR", default_value = "10.244.0.0/16")]
        cluster_cidr: String,
        /// Prefix length of the pod CIDR assigned to each node.
        #[arg(long, env = "TACHYK_NODE_CIDR_MASK_SIZE", default_value_t = 24)]
        node_cidr_mask_size: u8,
        /// Pod CNI provider mode: builtin (tachyk-net) | external (Bring-Your-Own-CNI).
        #[arg(long, env = "TACHYK_CNI_MODE", default_value = "builtin")]
        cni: String,
        /// Directory containing external CNI configuration files (.conflist/.conf/.json).
        #[arg(long, env = "TACHYK_CNI_CONF_DIR", default_value = tachyk_net::cni::DEFAULT_CNI_CONF_DIR)]
        cni_conf_dir: PathBuf,
        /// Directory containing external CNI plugin binaries (CNI_PATH).
        #[arg(long, env = "TACHYK_CNI_BIN_DIR", default_value = tachyk_net::cni::DEFAULT_CNI_BIN_DIR)]
        cni_bin_dir: PathBuf,
        /// Optional built-in Gateway API L7 HTTP reverse proxy listen address (e.g. 0.0.0.0:8080).
        #[arg(long, env = "TACHYK_GATEWAY_BIND")]
        gateway_bind: Option<std::net::SocketAddr>,
        /// Optional built-in Gateway API L7 HTTPS (TLS SNI) reverse proxy listen address (e.g. 0.0.0.0:8443).
        #[arg(long, env = "TACHYK_GATEWAY_HTTPS_BIND")]
        gateway_https_bind: Option<std::net::SocketAddr>,
        /// Contact email address for automatic ACME / Let's Encrypt TLS certificate registration.
        #[arg(long, env = "TACHYK_ACME_EMAIL")]
        acme_email: Option<String>,
        /// ACME v2 directory URL (defaults to Let's Encrypt production, or staging with --acme-staging).
        #[arg(long, env = "TACHYK_ACME_DIRECTORY")]
        acme_directory: Option<String>,
        /// Use Let's Encrypt staging ACME v2 directory for testing automatic TLS issuance.
        #[arg(long, env = "TACHYK_ACME_STAGING")]
        acme_staging: bool,
        /// Comma-separated domain names for automatic ACME TLS provisioning (in addition to Gateway HTTPS hostnames).
        #[arg(long, env = "TACHYK_ACME_DOMAINS", value_delimiter = ',')]
        acme_domains: Vec<String>,
        /// Enable optional node-to-node WireGuard auto-mesh peer registry and key exchange (off by default).
        #[arg(long, env = "TACHYK_WG_AUTO_MESH")]
        wg_auto_mesh: bool,
        /// Enable optional control-plane UDP relay fallback for NAT-traversed WireGuard mesh peers (requires --wg-auto-mesh).
        #[arg(long, env = "TACHYK_WG_RELAY")]
        wg_relay: bool,
        /// UDP bind address for the optional control-plane WireGuard mesh relay fallback.
        #[arg(long, env = "TACHYK_WG_RELAY_ADDR", default_value = "0.0.0.0:51821")]
        wg_relay_addr: std::net::SocketAddr,
        /// Path to Kubernetes EncryptionConfiguration YAML/JSON for Secrets encryption at rest.
        #[arg(long, env = "TACHYK_ENCRYPTION_PROVIDER_CONFIG")]
        encryption_provider_config: Option<PathBuf>,
        /// Path to a 256-bit local KEK file for envelope encryption of Kubernetes Secrets at rest.
        #[arg(long, env = "TACHYK_SECRETS_ENCRYPTION_KEY_FILE")]
        secrets_encryption_key_file: Option<PathBuf>,
        /// Disable default at-rest encryption of Kubernetes Secrets (insecure; emits a warning and fails tachyk doctor).
        #[arg(long, default_value_t = false)]
        insecure_plaintext_secrets: bool,
        /// Custom S3-compatible endpoint URL for scheduled cluster backups (AWS S3, R2, Hetzner, Scaleway, MinIO).
        #[arg(long, env = "TACHYK_S3_BACKUP_ENDPOINT")]
        s3_backup_endpoint: Option<String>,
        /// S3 bucket name for scheduled cluster backups (enables background backup loop when set with --s3-backup-interval).
        #[arg(long, env = "TACHYK_S3_BACKUP_BUCKET")]
        s3_backup_bucket: Option<String>,
        /// S3 region name for scheduled cluster backups.
        #[arg(long, env = "TACHYK_S3_BACKUP_REGION", default_value = "us-east-1")]
        s3_backup_region: String,
        /// Object key prefix for scheduled S3 cluster backups.
        #[arg(
            long,
            env = "TACHYK_S3_BACKUP_PREFIX",
            default_value = "tachyk-backups"
        )]
        s3_backup_prefix: String,
        /// Interval between scheduled S3 cluster backups (e.g. 15m, 1h, 6h, 24h).
        #[arg(long, env = "TACHYK_S3_BACKUP_INTERVAL")]
        s3_backup_interval: Option<String>,
        /// Number of recent scheduled S3 backups to retain (0 disables automatic pruning).
        #[arg(long, env = "TACHYK_S3_BACKUP_RETENTION", default_value_t = 24)]
        s3_backup_retention: usize,
        /// Path to a 256-bit encryption key file for client-side AEAD encryption of scheduled S3 backups.
        #[arg(long, env = "TACHYK_S3_BACKUP_ENCRYPTION_KEY_FILE")]
        s3_backup_encryption_key_file: Option<PathBuf>,
        /// Tiered retention for scheduled S3 backups: always keep the N newest backups (replaces --s3-backup-retention when any tiered flag is set).
        #[arg(long, env = "TACHYK_S3_BACKUP_KEEP_LAST")]
        s3_backup_keep_last: Option<usize>,
        /// Tiered retention for scheduled S3 backups: keep the newest backup in each of the N most recent UTC hours that have a backup.
        #[arg(long, env = "TACHYK_S3_BACKUP_KEEP_HOURLY")]
        s3_backup_keep_hourly: Option<usize>,
        /// Tiered retention for scheduled S3 backups: keep the newest backup in each of the N most recent UTC days that have a backup.
        #[arg(long, env = "TACHYK_S3_BACKUP_KEEP_DAILY")]
        s3_backup_keep_daily: Option<usize>,
        /// Tiered retention for scheduled S3 backups: keep the newest backup in each of the N most recent ISO weeks (Monday 00:00 UTC) that have a backup.
        #[arg(long, env = "TACHYK_S3_BACKUP_KEEP_WEEKLY")]
        s3_backup_keep_weekly: Option<usize>,
        /// Protect each scheduled S3 backup with Object Lock retention for this many days (requires a bucket created with Object Lock enabled).
        #[arg(long, env = "TACHYK_S3_BACKUP_OBJECT_LOCK_DAYS", value_name = "DAYS")]
        s3_backup_object_lock_days: Option<u32>,
        /// Object Lock retention mode for scheduled S3 backups: GOVERNANCE or COMPLIANCE.
        #[arg(
            long,
            env = "TACHYK_S3_BACKUP_OBJECT_LOCK_MODE",
            default_value = "GOVERNANCE",
            requires = "s3_backup_object_lock_days"
        )]
        s3_backup_object_lock_mode: String,
        /// Optional path to an S3 credentials file (JSON or INI/env KEY=VALUE format) for scheduled S3 backups.
        #[arg(long, env = "TACHYK_S3_CREDENTIALS_FILE")]
        s3_credentials_file: Option<PathBuf>,
        /// PEM bundle with additional CA certificates trusted for the scheduled S3 backup endpoint over HTTPS (for example a private CA).
        #[arg(long, env = "TACHYK_S3_BACKUP_CA_FILE", value_name = "PEM")]
        s3_backup_ca_file: Option<PathBuf>,
        /// Enable cluster-wide strict multi-tenancy namespace isolation (blocks cross-namespace Service/DNS discovery and traffic by default and enforces baseline Pod Security Standards on tenant namespaces).
        #[arg(long, env = "TACHYK_MULTI_TENANCY_ISOLATION")]
        multi_tenancy_isolation: bool,
        /// Root directory for built-in local-path CSI persistent volumes and snapshots.
        #[arg(long, env = "TACHYK_LOCAL_STORAGE_PATH", default_value = tachyk_agent::csi::DEFAULT_LOCAL_STORAGE_PATH)]
        local_storage_path: PathBuf,
        /// Enable built-in local-path CSI driver and default StorageClass/VolumeSnapshotClass (enabled by default).
        #[arg(long, env = "TACHYK_ENABLE_LOCAL_CSI", default_value_t = true, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
        enable_local_csi: bool,
        /// Optional Webhook SIEM sink URL for batched Kubernetes audit.k8s.io/v1 EventList POSTs.
        #[arg(long, env = "TACHYK_AUDIT_WEBHOOK_URL")]
        audit_webhook_url: Option<String>,
        /// Optional OpenTelemetry OTLP/HTTP JSON endpoint for audit log streaming (/v1/logs).
        #[arg(long, env = "TACHYK_AUDIT_OTLP_ENDPOINT")]
        audit_otlp_endpoint: Option<String>,
        /// Optional S3 bucket name for partitioned JSONL audit log archival.
        #[arg(long, env = "TACHYK_AUDIT_S3_BUCKET")]
        audit_s3_bucket: Option<String>,
        /// Optional custom S3-compatible endpoint URL (Cloudflare R2, MinIO, Hetzner/Scaleway S3).
        #[arg(long, env = "TACHYK_AUDIT_S3_ENDPOINT")]
        audit_s3_endpoint: Option<String>,
        /// AWS/S3 region used for SigV4 signing of S3 audit uploads.
        #[arg(long, env = "TACHYK_AUDIT_S3_REGION", default_value = "us-east-1")]
        audit_s3_region: String,
        /// Key prefix for partitioned S3 JSONL audit objects (prefix/YYYY/MM/DD/HH/...jsonl.gz).
        #[arg(long, env = "TACHYK_AUDIT_S3_PREFIX", default_value = "tachyk-audit")]
        audit_s3_prefix: String,
        /// Optional path to a Kubernetes audit.k8s.io/v1 Policy YAML/JSON file.
        #[arg(long, env = "TACHYK_AUDIT_POLICY_FILE")]
        audit_policy_file: Option<PathBuf>,
        /// SPIFFE trust domain for the built-in workload identity CA and pod SVIDs.
        #[arg(
            long,
            env = "TACHYK_SPIFFE_TRUST_DOMAIN",
            default_value = "cluster.local"
        )]
        spiffe_trust_domain: String,
        /// Default lifetime for issued pod X.509-SVIDs and JWT-SVIDs (e.g. 30m, 1h, 24h).
        #[arg(long, env = "TACHYK_SPIFFE_SVID_TTL", default_value = "1h")]
        spiffe_svid_ttl: String,
        /// Automatically project SPIFFE X.509-SVID and JWT-SVID bundles into all pods for zero-config pod-to-pod mTLS.
        #[arg(long, env = "TACHYK_ENABLE_POD_MTLS")]
        enable_pod_mtls: bool,
        /// Enable built-in Node Problem Detector health projection on the control plane (enabled by default).
        #[arg(long, env = "TACHYK_NODE_PROBLEM_DETECTOR", default_value_t = true, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
        node_problem_detector: bool,
        /// Enable automatic node remediation (cordon -> drain -> self-heal -> replace) on unhealthy nodes (off by default).
        #[arg(long, env = "TACHYK_AUTO_REMEDIATION")]
        auto_remediation: bool,
        /// Cluster-wide maximum unavailable nodes during automatic remediation (count or percentage, e.g. 1 or 25%).
        #[arg(long, env = "TACHYK_REMEDIATION_MAX_UNAVAILABLE", default_value = "1")]
        remediation_max_unavailable: String,
        /// Per-node cooldown duration between automatic remediation escalations (e.g. 10m, 600s).
        #[arg(long, env = "TACHYK_REMEDIATION_COOLDOWN", default_value = "10m")]
        remediation_cooldown: String,
        /// Node heartbeat staleness threshold before automatic remediation treats a node as unresponsive (e.g. 60s).
        #[arg(
            long,
            env = "TACHYK_REMEDIATION_HEARTBEAT_TIMEOUT",
            default_value = "60s"
        )]
        remediation_heartbeat_timeout: String,
        /// Graceful pod eviction timeout in seconds during automatic node drain.
        #[arg(
            long,
            env = "TACHYK_REMEDIATION_DRAIN_GRACE_SECS",
            default_value_t = 30
        )]
        remediation_drain_grace_secs: u64,
        /// Cloud/provider hook for Stage 4 node replacement: none | webhook | hetzner | scaleway | fly | bare-metal-ipxe.
        #[arg(long, env = "TACHYK_REMEDIATION_PROVIDER", default_value = "none")]
        remediation_provider: String,
        /// Optional HTTP webhook URL invoked for Stage 4 automatic node replacement.
        #[arg(long, env = "TACHYK_REMEDIATION_WEBHOOK")]
        remediation_webhook: Option<String>,
        /// Run automatic node remediation in dry-run mode (plan and audit only, no mutations).
        #[arg(long, env = "TACHYK_REMEDIATION_DRY_RUN")]
        remediation_dry_run: bool,
        /// Opt-in cloud provider integration (`none` or `openstack`; vendor-neutral default: `none`).
        #[arg(long, env = "TACHYK_CLOUD_PROVIDER", default_value = "none")]
        cloud_provider: String,
        /// Path to OpenStack `clouds.yaml` for Nova/Keystone lifecycle integration.
        #[arg(long, env = "OS_CLIENT_CONFIG_FILE")]
        openstack_clouds_file: Option<PathBuf>,
        /// Cloud profile name inside OpenStack `clouds.yaml`.
        #[arg(long, env = "OS_CLOUD")]
        openstack_cloud: Option<String>,
        /// OpenStack region name override for Keystone service catalog discovery.
        #[arg(long, env = "OS_REGION_NAME")]
        openstack_region: Option<String>,
        /// Safety brake: pause all automatic remediation when this many nodes (count or percentage, e.g. 3 or 30%) are simultaneously NotReady or stale; percentage mode also pauses at 3 or more nodes and never on a single node failure.
        #[arg(long, env = "TACHYK_REMEDIATION_MAX_UNHEALTHY", default_value = "30%")]
        remediation_max_unhealthy: String,
        /// Safety brake: host:port or http(s) URL the control plane must be able to reach before remediating nodes (detects a partitioned control plane).
        #[arg(long, env = "TACHYK_REMEDIATION_PROBE_TARGET")]
        remediation_probe_target: Option<String>,
    },
    /// Pull and unpack OCI container images into the local content-addressed rootfs cache.
    Image {
        #[command(subcommand)]
        cmd: ImageCmd,
    },
    /// Run the built-in OCI Distribution v2 pull-through cache / registry mirror server.
    Registry {
        #[command(subcommand)]
        cmd: RegistryCmd,
    },
    /// Generate and issue zero-dependency cluster CA, server, and client mTLS certificates.
    Cert {
        #[command(subcommand)]
        cmd: sec_cli::CertCmd,
    },
    /// Render or refresh an admin kubeconfig using the active CA trust bundle (old+new during phase 1).
    Kubeconfig {
        /// PKI directory containing ca.crt, admin.crt, and admin.key (default: <data-dir>/pki).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Refresh and print the standalone kubeconfig for a named Cell.
        #[arg(long)]
        cell: Option<String>,
        /// Kubernetes API server URL to embed in the kubeconfig.
        #[arg(long, default_value = "https://127.0.0.1:6443")]
        server: String,
        /// Context and cluster name (default: tachyk).
        #[arg(long)]
        context: Option<String>,
        /// Write the kubeconfig to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Merge/update the context in-place inside --out instead of overwriting the whole file.
        #[arg(long)]
        merge: bool,
    },
    /// Inspect SPIFFE workload identities and export the cluster SPIFFE trust bundle.
    Spiffe {
        #[command(subcommand)]
        cmd: sec_cli::SpiffeCmd,
    },
    /// Inspect and evaluate built-in in-memory RBAC policies.
    Rbac {
        #[command(subcommand)]
        cmd: sec_cli::RbacCmd,
    },
    /// Manage isolated virtual Kubernetes sub-clusters (Cells) with auto-sleep and instant snapshot/clone.
    Cell {
        #[command(subcommand)]
        cmd: cell_cli::CellCmd,
    },
    /// Generate, validate, diff, and upgrade version-pinned GitOps platform repositories (Argo CD or Flux).
    Platform {
        #[command(subcommand)]
        cmd: platform_cli::PlatformCmd,
    },
    /// Serve the browser-based Kubernetes playground backed by ephemeral per-session Cells.
    Playground {
        #[command(subcommand)]
        cmd: playground_cli::PlaygroundCmd,
    },
    /// Provision and manage isolated multi-tenant namespaces.
    Tenant {
        #[command(subcommand)]
        cmd: tenant_cli::TenantCmd,
    },
    /// Manage Kubernetes Secrets encryption-at-rest keys, rotation, and status.
    Secrets {
        #[command(subcommand)]
        cmd: sec_cli::SecretsCmd,
    },
    /// Apply standard Kubernetes YAML manifests (v1 Pod, v1 Service, apps/v1 Deployment).
    Apply {
        /// Path to Kubernetes YAML file (supports multi-document --- manifests).
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Validate and print parsed resources without writing to the store.
        #[arg(long)]
        dry_run: bool,
        /// Wait for fdatasync durability on every applied resource.
        #[arg(long)]
        durable: bool,
    },
    /// Benchmark mTLS TLS 1.3 overhead, in-memory RBAC latency, and bulk Kubernetes YAML apply.
    BenchSecurity {
        #[arg(long, default_value_t = 8)]
        threads: usize,
        #[arg(long, default_value_t = 4_000)]
        ops_per_thread: usize,
        #[arg(long, default_value_t = 500)]
        durable_ops_per_thread: usize,
        #[arg(long, default_value_t = 1_000)]
        manifests: usize,
    },
    /// Manage cluster Nodes.
    Node {
        #[command(subcommand)]
        cmd: NodeCmd,
    },
    /// Manage Pods.
    Pod {
        #[command(subcommand)]
        cmd: PodCmd,
    },
    /// Manage Deployments.
    Deploy {
        #[command(subcommand)]
        cmd: DeployCmd,
    },
    /// Benchmark end-to-end event-driven scheduling (local in-process or remote via --addr).
    BenchScheduler {
        #[arg(long, default_value_t = 100)]
        nodes: usize,
        #[arg(long, default_value_t = 1_000)]
        pods: usize,
        #[arg(long)]
        durable: bool,
    },
    /// Store or update a key-value entry.
    Put {
        key: String,
        value: String,
        /// Do not explicitly wait for fdatasync before returning.
        #[arg(long)]
        no_wait: bool,
    },
    /// Read a key from the in-memory store (optionally at a historical MVCC revision).
    Get {
        key: String,
        #[arg(long)]
        revision: Option<u64>,
    },
    /// Delete a key from the store.
    Delete {
        key: String,
        #[arg(long)]
        no_wait: bool,
    },
    /// List keys matching an optional prefix.
    List {
        #[arg(default_value = "")]
        prefix: String,
    },
    /// Watch real-time Put/Delete events matching an optional prefix.
    Watch {
        #[arg(default_value = "")]
        prefix: String,
        /// Stop after receiving N events (0 = stream forever).
        #[arg(long, default_value_t = 0)]
        count: usize,
    },
    /// Run the portable Node-Agent (registers node, watches scheduled pods, executes isolated workloads).
    Agent {
        /// Unique node name registered in tachyk serve.
        #[arg(long)]
        node: String,
        /// Override auto-detected CPU capacity in millicores.
        #[arg(long)]
        cpu_m: Option<u64>,
        /// Override auto-detected memory capacity in MiB.
        #[arg(long)]
        mem_mib: Option<u64>,
        /// Isolation backend: auto | oci | linux-ns | sandbox.
        #[arg(long, default_value = "auto")]
        runtime: String,
        /// Working directory for per-pod sandboxes and logs.
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Node heartbeat interval in milliseconds.
        #[arg(long, default_value_t = 5000)]
        heartbeat_ms: u64,
        /// Persist pod status transitions durably (fdatasync) on the server.
        #[arg(long)]
        durable: bool,
        /// Enable Linux Seccomp-BPF syscall filtering for spawned workloads.
        #[arg(long)]
        seccomp: bool,
        /// Enable Linux Landlock LSM filesystem confinement and process hardening for spawned workloads.
        #[arg(long)]
        landlock: bool,
        /// Pod network overlay: none | vxlan | wireguard (default none: single-node, no overlay overhead).
        #[arg(long, env = "TACHYK_OVERLAY_MODE")]
        overlay_mode: Option<String>,
        /// Underlay parent interface for the VXLAN overlay.
        #[arg(long, env = "TACHYK_OVERLAY_INTERFACE")]
        overlay_interface: Option<String>,
        /// Overlay UDP port (VXLAN: 4789 or 8472; WireGuard listen port, default 51820).
        #[arg(long, env = "TACHYK_OVERLAY_PORT")]
        overlay_port: Option<u16>,
        /// File holding the local WireGuard private key (required for --overlay-mode wireguard).
        #[arg(long, env = "TACHYK_OVERLAY_WG_KEY_FILE")]
        overlay_wg_key_file: Option<PathBuf>,
        /// Pod interface MTU for pod eth0, veth pairs, and the pod bridge (default: uplink MTU minus the overlay encapsulation overhead).
        #[arg(long, env = "TACHYK_POD_MTU", value_name = "BYTES", value_parser = clap::value_parser!(u16).range(68..=65535))]
        pod_mtu: Option<u16>,
        /// MTU of the VXLAN or WireGuard overlay device (default: uplink MTU minus the encapsulation overhead).
        #[arg(long, env = "TACHYK_OVERLAY_MTU", value_name = "BYTES", value_parser = clap::value_parser!(u16).range(68..=65535))]
        overlay_mtu: Option<u16>,
        /// Enable optional automatic WireGuard key exchange and peer discovery (off by default).
        #[arg(long, env = "TACHYK_WG_AUTO_MESH")]
        wg_auto_mesh: bool,
        /// Advertise NAT-behind status and allow control-plane UDP relay fallback for WireGuard mesh traffic.
        #[arg(long, env = "TACHYK_WG_RELAY")]
        wg_relay: bool,
        /// Optional control-plane UDP relay endpoint (host:port) for NAT fallback.
        #[arg(long, env = "TACHYK_WG_RELAY_ADDR")]
        wg_relay_addr: Option<std::net::SocketAddr>,
        /// Pod CNI provider mode: builtin (tachyk-net) | external (Bring-Your-Own-CNI).
        #[arg(long, env = "TACHYK_CNI_MODE", default_value = "builtin")]
        cni: String,
        /// Directory containing external CNI configuration files (.conflist/.conf/.json).
        #[arg(long, env = "TACHYK_CNI_CONF_DIR", default_value = tachyk_net::cni::DEFAULT_CNI_CONF_DIR)]
        cni_conf_dir: PathBuf,
        /// Directory containing external CNI plugin binaries (CNI_PATH).
        #[arg(long, env = "TACHYK_CNI_BIN_DIR", default_value = tachyk_net::cni::DEFAULT_CNI_BIN_DIR)]
        cni_bin_dir: PathBuf,
        /// Container image rootfs storage driver: auto | composefs | overlayfs.
        #[arg(long, env = "TACHYK_IMAGE_STORE", default_value = "auto")]
        image_store: String,
        /// Optional OCI registry mirror URL (e.g. http://10.0.0.1:5000) tried before upstream registries.
        #[arg(long, env = "TACHYK_REGISTRY_MIRROR")]
        registry_mirror: Option<String>,
        /// Root directory for built-in local-path CSI persistent volumes and snapshots.
        #[arg(long, env = "TACHYK_LOCAL_STORAGE_PATH", default_value = tachyk_agent::csi::DEFAULT_LOCAL_STORAGE_PATH)]
        local_storage_path: PathBuf,
        /// Enable built-in local-path CSI driver and default StorageClass/VolumeSnapshotClass (enabled by default).
        #[arg(long, env = "TACHYK_ENABLE_LOCAL_CSI", default_value_t = true, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
        enable_local_csi: bool,
        /// Enable zero-config NVIDIA CDI and host GPU auto-detection (true by default).
        #[arg(long, env = "TACHYK_ENABLE_GPU_CDI", default_value_t = true, action = clap::ArgAction::Set)]
        enable_gpu_cdi: bool,
        /// Additional or override CDI specification directories (defaults to /etc/cdi and /var/run/cdi).
        #[arg(
            long = "gpu-cdi-dir",
            env = "TACHYK_GPU_CDI_DIR",
            value_delimiter = ','
        )]
        gpu_cdi_dir: Vec<PathBuf>,
        /// Number of logical schedulable GPU replicas per physical GPU for time-slicing (default 1).
        #[arg(long, env = "TACHYK_GPU_TIME_SLICING_REPLICAS", default_value_t = 1)]
        gpu_time_slicing_replicas: u32,
        /// Enable built-in Node Problem Detector continuous health monitoring on this node (enabled by default).
        #[arg(long, env = "TACHYK_NODE_PROBLEM_DETECTOR", default_value_t = true, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
        node_problem_detector: bool,
        /// Node Problem Detector evaluation interval in seconds.
        #[arg(long, env = "TACHYK_NPD_INTERVAL_SECS", default_value_t = 30)]
        npd_interval_secs: u64,
        /// Disk usage percentage threshold triggering DiskPressure (0..=100).
        #[arg(long, env = "TACHYK_NPD_DISK_PRESSURE_PCT", default_value_t = 85)]
        npd_disk_pressure_pct: u8,
        /// Memory usage percentage threshold triggering MemoryPressure (0..=100).
        #[arg(long, env = "TACHYK_NPD_MEMORY_PRESSURE_PCT", default_value_t = 90)]
        npd_memory_pressure_pct: u8,
        /// PID usage percentage threshold triggering PIDPressure (0..=100).
        #[arg(long, env = "TACHYK_NPD_PID_PRESSURE_PCT", default_value_t = 85)]
        npd_pid_pressure_pct: u8,
        /// Number of OOM kills within the sliding window triggering FrequentOOM.
        #[arg(long, env = "TACHYK_NPD_OOM_BURST_THRESHOLD", default_value_t = 3)]
        npd_oom_burst_threshold: u64,
        /// Opt-in cloud provider metadata discovery (`none` or `openstack`; default: `none`).
        #[arg(long, env = "TACHYK_CLOUD_PROVIDER", default_value = "none")]
        cloud_provider: String,
        /// Failure domain (zone, site, or rack) of this node, stored as the node label topology.kubernetes.io/zone. Falls back to TACHYK_FAILURE_DOMAIN; never queried from a cloud metadata service.
        #[arg(long, value_name = "DOMAIN", env = "TACHYK_FAILURE_DOMAIN")]
        failure_domain: Option<String>,
        /// Refuse to start if required Linux kernel security features are missing.
        #[arg(long, env = "TACHYK_STRICT_KERNEL")]
        strict_kernel: bool,
        /// Apply KSPP and Kubernetes-compatible kernel hardening sysctls at startup (requires CAP_SYS_ADMIN).
        #[arg(long, env = "TACHYK_APPLY_KERNEL_SYSCTLS")]
        apply_kernel_sysctls: bool,
    },
    /// Benchmark end-to-end Pod cold-start (Put -> Scheduled -> Agent Spawn -> Running -> Succeeded).
    BenchAgent {
        /// Number of pods to execute.
        #[arg(long, default_value_t = 100)]
        pods: usize,
        /// Run sequentially (1 pod at a time) instead of concurrent burst.
        #[arg(long)]
        sequential: bool,
        /// Workload binary to execute inside each pod.
        #[arg(long, default_value = "/bin/true")]
        cmd: String,
        /// Optional arguments passed to --cmd.
        #[arg(long = "arg")]
        args: Vec<String>,
    },
    /// Manage Services and view matched Pod endpoints.
    Svc {
        #[command(subcommand)]
        cmd: net_cli::SvcCmd,
    },
    /// Run the lean networking daemon (Watch EndpointRegistry + In-Memory UDP/TCP DNS + L4 TCP Proxy).
    Net {
        /// UDP/TCP bind address for the in-memory DNS server.
        #[arg(long, default_value = "0.0.0.0:5353")]
        dns_bind: std::net::SocketAddr,
        /// Optional upstream DNS resolver(s) (repeatable, e.g. --dns-upstream 1.1.1.1:53). Defaults to all nameservers in host /etc/resolv.conf.
        #[arg(long = "dns-upstream")]
        dns_upstream: Vec<std::net::SocketAddr>,
        /// Maximum entries in the in-memory upstream DNS TTL cache (0 disables caching).
        #[arg(long, default_value_t = tachyk_net::DEFAULT_DNS_CACHE_MAX_ENTRIES)]
        dns_cache_size: usize,
        /// Optional TCP bind address for the L4 service proxy (disabled unless set or --proxy-service is provided).
        #[arg(long)]
        proxy_bind: Option<std::net::SocketAddr>,
        /// Optional target service (<ns>/<name>) to route proxy traffic to.
        #[arg(long)]
        proxy_service: Option<String>,
        /// Enable opt-in eBPF SOCKMAP / SK_MSG socket redirection with splice(2) fallback.
        #[arg(long)]
        sockmap: bool,
        /// Enable eBPF Service load balancing (cgroup/connect4, connect6, sockops) with automatic netlink nf_tables fallback.
        #[arg(long)]
        ebpf_lb: bool,
        /// Enable eBPF NetworkPolicy enforcement on TCX/TC or cgroup hooks with automatic fallback.
        #[arg(long)]
        ebpf_policy: bool,
        /// Enable XDP NodePort and ClusterIP ingress fast path on the node uplink interface with automatic native/generic detection and proxy fallback.
        #[arg(long)]
        xdp_nodeport: bool,
        /// Optional uplink network interface name for XDP NodePort attachment (auto-detects default route when omitted).
        #[arg(long)]
        xdp_iface: Option<String>,
    },
    /// Benchmark In-Memory DNS QPS, Endpoint Convergence, and L4 Proxy throughput/latency.
    BenchNet {
        /// Live tachyk net DNS UDP address.
        #[arg(long, default_value = "127.0.0.1:5353")]
        dns_addr: std::net::SocketAddr,
        /// Live tachyk net L4 TCP proxy address.
        #[arg(long, default_value = "127.0.0.1:8080")]
        proxy_addr: std::net::SocketAddr,
        /// Number of UDP DNS queries per phase.
        #[arg(long, default_value_t = 40_000)]
        dns_ops: usize,
        /// Concurrent client worker tasks.
        #[arg(long, default_value_t = 8)]
        threads: usize,
        /// Number of endpoint convergence updates (Pod Put -> Watch -> DNS visible).
        #[arg(long, default_value_t = 1_000)]
        convergence_ops: usize,
        /// Number of small TCP RPC roundtrips through the L4 proxy.
        #[arg(long, default_value_t = 20_000)]
        rpc_ops: usize,
        /// Payload volume in MiB for the L4 proxy streaming throughput test.
        #[arg(long, default_value_t = 256)]
        stream_mib: usize,
    },
    /// Inspect Raft HA cluster status.
    /// Join a worker node to a tachyk control plane (1-command --url) or add a Raft voting peer (--peer --node-id).
    Join {
        /// Control-plane API endpoint for worker node join (e.g. 10.0.0.10:7443).
        #[arg(long)]
        url: Option<String>,
        /// Deprecated and rejected by default: cluster join token (recorded for authenticated worker join). Process arguments are readable by every local user; use --token-file or TACHYK_JOIN_TOKEN.
        #[arg(long)]
        token: Option<String>,
        /// File holding the cluster join token (mode 0600 or stricter).
        #[arg(long, value_name = "PATH")]
        token_file: Option<PathBuf>,
        /// Accept the deprecated --token argument, which exposes the token in /proc/<pid>/cmdline (prints a warning).
        #[arg(long)]
        allow_insecure_token_arg: bool,
        /// Accept a token file that is readable or writable by group or others.
        #[arg(long)]
        allow_insecure_token_file_permissions: bool,
        /// Worker node name (defaults to host name or worker-<ip>).
        #[arg(long)]
        node_name: Option<String>,
        /// Advertised node IPv4 address (auto-detected when omitted).
        #[arg(long)]
        node_ip: Option<String>,
        /// Worker container runtime backend (auto, oci, linux-ns, sandbox).
        #[arg(long, default_value = "auto")]
        runtime: String,
        /// Worker pod working directory.
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Enable Linux Seccomp-BPF syscall filtering for spawned workloads.
        #[arg(long)]
        seccomp: bool,
        /// Enable Linux Landlock LSM filesystem confinement for spawned workloads.
        #[arg(long)]
        landlock: bool,
        /// Extra node label in key=value format (repeatable).
        #[arg(long = "label", value_name = "KEY=VALUE")]
        labels: Vec<String>,
        /// Pod network overlay: none | vxlan | wireguard (default none: single-node, no overlay overhead).
        #[arg(long, env = "TACHYK_OVERLAY_MODE")]
        overlay_mode: Option<String>,
        /// Underlay parent interface for the VXLAN overlay.
        #[arg(long, env = "TACHYK_OVERLAY_INTERFACE")]
        overlay_interface: Option<String>,
        /// Overlay UDP port (VXLAN: 4789 or 8472; WireGuard listen port, default 51820).
        #[arg(long, env = "TACHYK_OVERLAY_PORT")]
        overlay_port: Option<u16>,
        /// File holding the local WireGuard private key (required for --overlay-mode wireguard).
        #[arg(long, env = "TACHYK_OVERLAY_WG_KEY_FILE")]
        overlay_wg_key_file: Option<PathBuf>,
        /// Pod interface MTU for pod eth0, veth pairs, and the pod bridge (default: uplink MTU minus the overlay encapsulation overhead).
        #[arg(long, env = "TACHYK_POD_MTU", value_name = "BYTES", value_parser = clap::value_parser!(u16).range(68..=65535))]
        pod_mtu: Option<u16>,
        /// MTU of the VXLAN or WireGuard overlay device (default: uplink MTU minus the encapsulation overhead).
        #[arg(long, env = "TACHYK_OVERLAY_MTU", value_name = "BYTES", value_parser = clap::value_parser!(u16).range(68..=65535))]
        overlay_mtu: Option<u16>,
        /// Enable optional automatic WireGuard key exchange and peer discovery (off by default).
        #[arg(long, env = "TACHYK_WG_AUTO_MESH")]
        wg_auto_mesh: bool,
        /// Advertise NAT-behind status and allow control-plane UDP relay fallback for WireGuard mesh traffic.
        #[arg(long, env = "TACHYK_WG_RELAY")]
        wg_relay: bool,
        /// Optional control-plane UDP relay endpoint (host:port) for NAT fallback.
        #[arg(long, env = "TACHYK_WG_RELAY_ADDR")]
        wg_relay_addr: Option<std::net::SocketAddr>,
        /// Pod CNI provider mode: builtin (tachyk-net) | external (Bring-Your-Own-CNI).
        #[arg(long, env = "TACHYK_CNI_MODE", default_value = "builtin")]
        cni: String,
        /// Directory containing external CNI configuration files (.conflist/.conf/.json).
        #[arg(long, env = "TACHYK_CNI_CONF_DIR", default_value = tachyk_net::cni::DEFAULT_CNI_CONF_DIR)]
        cni_conf_dir: PathBuf,
        /// Directory containing external CNI plugin binaries (CNI_PATH).
        #[arg(long, env = "TACHYK_CNI_BIN_DIR", default_value = tachyk_net::cni::DEFAULT_CNI_BIN_DIR)]
        cni_bin_dir: PathBuf,
        /// Container image rootfs storage driver: auto | composefs | overlayfs.
        #[arg(long, env = "TACHYK_IMAGE_STORE", default_value = "auto")]
        image_store: String,
        /// Optional OCI registry mirror URL (e.g. http://10.0.0.1:5000) tried before upstream registries.
        #[arg(long, env = "TACHYK_REGISTRY_MIRROR")]
        registry_mirror: Option<String>,
        /// Root directory for built-in local-path CSI persistent volumes and snapshots.
        #[arg(long, env = "TACHYK_LOCAL_STORAGE_PATH", default_value = tachyk_agent::csi::DEFAULT_LOCAL_STORAGE_PATH)]
        local_storage_path: PathBuf,
        /// Enable built-in local-path CSI driver and default StorageClass/VolumeSnapshotClass (enabled by default).
        #[arg(long, env = "TACHYK_ENABLE_LOCAL_CSI", default_value_t = true, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
        enable_local_csi: bool,
        /// Enable zero-config NVIDIA CDI and host GPU auto-detection (true by default).
        #[arg(long, env = "TACHYK_ENABLE_GPU_CDI", default_value_t = true, action = clap::ArgAction::Set)]
        enable_gpu_cdi: bool,
        /// Additional or override CDI specification directories (defaults to /etc/cdi and /var/run/cdi).
        #[arg(
            long = "gpu-cdi-dir",
            env = "TACHYK_GPU_CDI_DIR",
            value_delimiter = ','
        )]
        gpu_cdi_dir: Vec<PathBuf>,
        /// Number of logical schedulable GPU replicas per physical GPU for time-slicing (default 1).
        #[arg(long, env = "TACHYK_GPU_TIME_SLICING_REPLICAS", default_value_t = 1)]
        gpu_time_slicing_replicas: u32,
        /// Enable built-in Node Problem Detector continuous health monitoring on this node (enabled by default).
        #[arg(long, env = "TACHYK_NODE_PROBLEM_DETECTOR", default_value_t = true, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
        node_problem_detector: bool,
        /// Node Problem Detector evaluation interval in seconds.
        #[arg(long, env = "TACHYK_NPD_INTERVAL_SECS", default_value_t = 30)]
        npd_interval_secs: u64,
        /// Disk usage percentage threshold triggering DiskPressure (0..=100).
        #[arg(long, env = "TACHYK_NPD_DISK_PRESSURE_PCT", default_value_t = 85)]
        npd_disk_pressure_pct: u8,
        /// Memory usage percentage threshold triggering MemoryPressure (0..=100).
        #[arg(long, env = "TACHYK_NPD_MEMORY_PRESSURE_PCT", default_value_t = 90)]
        npd_memory_pressure_pct: u8,
        /// PID usage percentage threshold triggering PIDPressure (0..=100).
        #[arg(long, env = "TACHYK_NPD_PID_PRESSURE_PCT", default_value_t = 85)]
        npd_pid_pressure_pct: u8,
        /// Number of OOM kills within the sliding window triggering FrequentOOM.
        #[arg(long, env = "TACHYK_NPD_OOM_BURST_THRESHOLD", default_value_t = 3)]
        npd_oom_burst_threshold: u64,
        /// Opt-in cloud provider metadata discovery (`none` or `openstack`; default: `none`).
        #[arg(long, env = "TACHYK_CLOUD_PROVIDER", default_value = "none")]
        cloud_provider: String,
        /// Existing Raft cluster peer address (host:port) to send the join RPC to.
        #[arg(long)]
        peer: Option<std::net::SocketAddr>,
        /// Unique numeric Raft node ID for the joining node.
        #[arg(long)]
        node_id: Option<u64>,
        /// Raft listen address of the joining node (defaults to <node-ip>:<7500+node_id>).
        #[arg(long)]
        raft_addr: Option<std::net::SocketAddr>,
        /// Send the Raft join RPC over mutual TLS using --tls-ca, --tls-cert, and --tls-key.
        #[arg(long, env = "TACHYK_RAFT_MTLS")]
        raft_mtls: bool,
        /// Linux kernel TLS mode for the Raft join RPC when --raft-mtls is set: off | auto | on.
        #[arg(long, env = "TACHYK_KTLS", default_value = "off")]
        ktls: String,
        /// Failure domain (zone, site, or rack) of this node, stored as the node label topology.kubernetes.io/zone and, for Raft voters, in the Raft member metadata. Falls back to TACHYK_FAILURE_DOMAIN or <data-dir>/failure-domain; never queried from a cloud metadata service.
        #[arg(long, value_name = "DOMAIN", env = "TACHYK_FAILURE_DOMAIN")]
        failure_domain: Option<String>,
    },
    /// Dynamically remove a voting node from a Raft cluster.
    Leave {
        /// Numeric Raft node ID to remove from the cluster.
        #[arg(long)]
        node_id: u64,
        /// Existing Raft cluster peer address (host:port) to send the leave RPC to.
        #[arg(long, default_value = "127.0.0.1:7501")]
        peer: std::net::SocketAddr,
        /// Send the Raft leave RPC over mutual TLS using --tls-ca, --tls-cert, and --tls-key.
        #[arg(long, env = "TACHYK_RAFT_MTLS")]
        raft_mtls: bool,
        /// Linux kernel TLS mode for the Raft leave RPC when --raft-mtls is set: off | auto | on.
        #[arg(long, env = "TACHYK_KTLS", default_value = "off")]
        ktls: String,
    },
    /// Automatic cloud worker node provisioning and scale-down (Node Autoscaler).
    Autoscaler {
        #[command(subcommand)]
        cmd: autoscaler_cli::AutoscalerCmd,
    },
    Cluster {
        #[command(subcommand)]
        cmd: raft_cli::ClusterCmd,
    },
    /// Maintenance windows and opt-in automatic upgrades (set, status, run-now, controller).
    Maintenance {
        #[command(subcommand)]
        cmd: maintenance::MaintenanceCmd,
    },
    /// Zero-downtime rolling control-plane and worker upgrades (preflight, plan, apply, status, rollback).
    Upgrade {
        #[command(subcommand)]
        cmd: upgrade::UpgradeCmd,
    },
    /// Verify release artifacts (SHA-256 checksums, Sigstore/Cosign bundles, and SLSA provenance).
    Verify(verify_cli::VerifyArgs),
    /// Benchmark 3-node Raft HA quorum writes and reads.
    BenchRaft {
        /// Comma-separated API endpoints of the Raft cluster nodes.
        #[arg(long)]
        addrs: String,
        /// Number of quorum write ops for MT benchmarks.
        #[arg(long, default_value_t = 4_000)]
        write_ops: usize,
        /// Number of read ops for MT read benchmark.
        #[arg(long, default_value_t = 40_000)]
        read_ops: usize,
        /// Concurrent client worker tasks.
        #[arg(long, default_value_t = 8)]
        threads: usize,
        /// Value payload size in bytes.
        #[arg(long, default_value_t = 256)]
        value_size: usize,
    },
    /// Show store, WAL, snapshot, and recovery status.
    Status {
        /// Output format: text | json. JSON adds named conditions (RaftQuorum, VotersSpreadAcrossFailureDomains, NodesReady, CertificatesValid).
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Persist an atomic snapshot and compact the WAL.
    Snapshot,
    /// Create, list, prune, and manage encrypted local or S3-compatible cluster backups (or PITR archive via --dest).
    Backup {
        /// Legacy PITR destination URI (e.g. s3://bucket/prefix or file:///path/to/backup).
        #[arg(long)]
        dest: Option<String>,
        #[command(subcommand)]
        cmd: Option<backup_cli::BackupCmd>,
    },
    /// Restore a verified (and optionally AEAD-encrypted) local or S3 cluster backup into --data-dir (or PITR archive via --src).
    Restore {
        /// Source local backup file or S3 URI (e.g. ./backup.tar.gz.enc or s3://bucket/prefix/backup.tar.gz.enc).
        source: Option<String>,
        /// Legacy PITR source backup URI (e.g. s3://bucket/prefix or file:///path/to/backup).
        #[arg(long)]
        src: Option<String>,
        /// Restore up to this MVCC revision (inclusive, PITR mode with --src).
        #[arg(long, conflicts_with = "target_time")]
        target_rev: Option<u64>,
        /// Restore as of this RFC 3339 timestamp (e.g. 2026-12-23T15:00:00Z, PITR mode with --src).
        #[arg(long, conflicts_with = "target_rev")]
        target_time: Option<String>,
        /// Path to the 256-bit encryption key file required to decrypt encrypted backups.
        #[arg(long, env = "TACHYK_BACKUP_ENCRYPTION_KEY_FILE")]
        encrypt_key_file: Option<PathBuf>,
        /// Allow overwriting an existing non-empty --data-dir.
        #[arg(long)]
        force: bool,
        /// Custom S3-compatible endpoint URL.
        #[arg(long, env = "TACHYK_S3_ENDPOINT")]
        s3_endpoint: Option<String>,
        /// S3 region name.
        #[arg(long, env = "TACHYK_S3_REGION", default_value = "us-east-1")]
        s3_region: String,
        /// Optional path to an S3 credentials file.
        #[arg(long, env = "TACHYK_S3_CREDENTIALS_FILE")]
        s3_credentials_file: Option<PathBuf>,
        /// Force S3 path-style addressing.
        #[arg(long)]
        s3_path_style: bool,
        /// PEM bundle with additional CA certificates trusted for HTTPS S3 endpoints (for example a private CA).
        #[arg(long, env = "TACHYK_S3_CA_FILE", value_name = "PEM")]
        s3_ca_file: Option<PathBuf>,
        /// Output machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },
    /// Multi-cluster Disaster Recovery (DR) federation: standby replication, fencing, failover, and failback.
    Dr {
        #[command(subcommand)]
        cmd: dr_cli::DrCmd,
    },
    /// Named point-in-time cluster state snapshots, diff, and atomic rollback.
    Rollback {
        #[command(subcommand)]
        cmd: rollback_cli::RollbackCmd,
    },
    /// Live migration of workloads between nodes or cluster state between clusters.
    Migrate {
        #[command(subcommand)]
        cmd: migrate_cli::MigrateCmd,
    },
    /// Read-only, sandboxed replay of WAL history and incident timelines for debugging and recovery analysis.
    Replay {
        /// WAL or PITR backup directory to inspect (defaults to global --data-dir).
        #[arg(long)]
        wal_dir: Option<PathBuf>,
        /// Inclusive lower MVCC revision bound.
        #[arg(long)]
        from_rev: Option<u64>,
        /// Inclusive upper MVCC revision bound.
        #[arg(long)]
        to_rev: Option<u64>,
        /// Inclusive lower RFC 3339 timestamp bound (e.g. 2026-12-27T10:00:00Z).
        #[arg(long)]
        from_time: Option<String>,
        /// Inclusive upper RFC 3339 timestamp bound (e.g. 2026-12-27T12:00:00Z).
        #[arg(long)]
        to_time: Option<String>,
        /// Filter replayed events and exported snapshot entries by key prefix.
        #[arg(long)]
        filter_prefix: Option<String>,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
        /// Export the reconstructed sandboxed state as a verified binary snapshot to this path.
        #[arg(long)]
        export_snapshot: Option<PathBuf>,
    },
    /// Start or manage a zero-config local Kubernetes development cluster.
    Dev {
        /// Cluster instance name for running multiple isolated local dev clusters side-by-side.
        #[arg(long, default_value = "default")]
        name: String,
        /// Local port to bind the Kubernetes API server on 127.0.0.1 (defaults to 6443 if free).
        #[arg(long)]
        port: Option<u16>,
        /// Run the local dev cluster in the background as a detached daemon.
        #[arg(long)]
        detach: bool,
        /// Use an ephemeral temporary data directory removed automatically on exit.
        #[arg(long)]
        ephemeral: bool,
        /// Apply one or more Kubernetes YAML/JSON manifest files or directories on boot.
        #[arg(long = "apply", value_name = "PATH")]
        apply: Vec<PathBuf>,
        /// Wait until /readyz returns 200 OK before reporting ready.
        #[arg(long)]
        wait_ready: bool,
        /// Write the standalone kubeconfig to a specific path.
        #[arg(long)]
        kubeconfig: Option<PathBuf>,
        /// Do not merge the tachyk-dev context into ~/.kube/config.
        #[arg(long)]
        no_kubeconfig_merge: bool,
        /// Optional dev lifecycle action (up, down, status, kubeconfig, reset; defaults to up).
        #[command(subcommand)]
        action: Option<dev_cli::DevAction>,
    },
    /// Run host and cluster preflight and health diagnostics with remediation hints.
    Doctor {
        /// Output format: text | json (profiles also accept sarif).
        #[arg(long, default_value = "text")]
        format: String,
        /// Kubernetes-compatible API base URL for live cluster checks (e.g. https://127.0.0.1:6443).
        #[arg(long)]
        api: Option<String>,
        /// Exit non-zero on warnings as well as failures.
        #[arg(long)]
        strict: bool,
        /// Check the running cluster against tachyk secure-default rules with severity ratings.
        #[arg(long)]
        security: bool,
        /// Run a named diagnostic profile instead of the default checks (available: hardening).
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// With --profile: when to exit non-zero: fail (default), warn, or none.
        #[arg(long, value_name = "LEVEL", requires = "profile")]
        fail_on: Option<String>,
        /// Capture a JSON cluster health baseline snapshot and write it atomically to this path.
        #[arg(long, value_name = "PATH", conflicts_with = "compare")]
        baseline: Option<PathBuf>,
        /// Compare the live cluster against a baseline snapshot written by --baseline.
        #[arg(long, value_name = "BASELINE_PATH")]
        compare: Option<PathBuf>,
        /// With --compare: file with one regular expression per line matching finding IDs of known pre-existing failures.
        #[arg(long, value_name = "PATH", requires = "compare")]
        allowlist: Option<PathBuf>,
        /// With --compare: output format, text | json (defaults to --format).
        #[arg(long, value_name = "FORMAT", requires = "compare")]
        output: Option<String>,
    },
    /// Generate an anonymized, deterministic diagnostic .tar.gz support bundle.
    SupportBundle {
        /// Output archive path (default: ./tachyk-support-bundle.tar.gz).
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Kubernetes-compatible API base URL to collect sanitized cluster snapshots from.
        #[arg(long)]
        api: Option<String>,
        /// Only include log files modified within this duration (e.g. 30s, 15m, 2h, 7d).
        #[arg(long)]
        since: Option<String>,
        /// Disable secret redaction (explicit opt-in; private keys are still removed).
        #[arg(long)]
        no_redact: bool,
        /// Mask the last octet of IPv4 addresses as A.B.C.xxx.
        #[arg(long)]
        mask_ips: bool,
    },
    /// Run reproducible latency, throughput, and RSS memory benchmarks (local or remote via --addr).
    Bench {
        /// Number of operations for read and hot-path write phases.
        #[arg(long, default_value_t = 100_000)]
        ops: usize,
        /// Number of worker threads / concurrent connections.
        #[arg(long, default_value_t = 8)]
        threads: usize,
        /// Value payload size in bytes.
        #[arg(long, default_value_t = 256)]
        value_size: usize,
        /// Number of durable group-committed writes across worker threads.
        #[arg(long, default_value_t = 4_000)]
        durable_ops: usize,
        /// Number of baseline synchronous unbatched fdatasync writes (local mode only).
        #[arg(long, default_value_t = 500)]
        baseline_ops: usize,
        /// Emit machine-readable JSON benchmark report instead of a table.
        #[arg(long)]
        json: bool,
    },
}

/// Merges overlay CLI flags with environment defaults.
#[allow(clippy::too_many_arguments)]
fn overlay_settings_from_cli(
    mode: Option<String>,
    interface: Option<String>,
    port: Option<u16>,
    wg_key_file: Option<PathBuf>,
    pod_mtu: Option<u16>,
    overlay_mtu: Option<u16>,
    node_ip: Option<&str>,
    wg_auto_mesh: bool,
    wg_relay: bool,
    wg_relay_addr: Option<std::net::SocketAddr>,
) -> Result<tachyk_agent::overlay_sync::OverlaySettings, String> {
    let mut settings = tachyk_agent::overlay_sync::OverlaySettings::from_env()?;
    if let Some(m) = mode {
        settings.mode = m.parse()?;
    }
    if interface.is_some() {
        settings.interface = interface;
    }
    if port.is_some() {
        settings.port = port;
    }
    if wg_key_file.is_some() {
        settings.wg_private_key_file = wg_key_file;
    }
    if pod_mtu.is_some() {
        settings.pod_mtu = pod_mtu;
    }
    if overlay_mtu.is_some() {
        settings.overlay_mtu = overlay_mtu;
    }
    if wg_auto_mesh {
        settings.wg_auto_mesh = true;
    }
    if wg_relay {
        settings.wg_relay = true;
    }
    if wg_relay_addr.is_some() {
        settings.wg_relay_addr = wg_relay_addr;
    }
    settings.node_ip = node_ip.and_then(|ip| ip.trim().parse().ok());
    Ok(settings)
}

fn cni_settings_from_cli(
    cni: String,
    conf_dir: PathBuf,
    bin_dir: PathBuf,
) -> Result<tachyk_net::cni::CniSettings, Box<dyn std::error::Error>> {
    let mode: tachyk_net::cni::CniMode = cni.parse().map_err(std::io::Error::other)?;
    Ok(tachyk_net::cni::CniSettings {
        mode,
        conf_dir,
        bin_dir,
    })
}

fn main() {
    tachyk_security::install_default_crypto_provider();
    let cli = Cli::parse();
    if let Some(mode) = cli.secret_memory.as_deref()
        && let Err(err) = tachyk_wal::secret_memory::configure_secret_memory(mode)
    {
        eprintln!("error: {err}");
        std::process::exit(2);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(err) = rt.block_on(run(cli)) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

struct MembershipTls<'a> {
    tls_ca: Option<&'a std::path::Path>,
    tls_cert: Option<&'a std::path::Path>,
    tls_key: Option<&'a std::path::Path>,
    server_name: &'a str,
}

async fn send_membership_rpc(
    tls_options: MembershipTls<'_>,
    require_mtls: bool,
    ktls: &str,
    peer: std::net::SocketAddr,
    req: tachyk_raft::rpc::RaftRpc,
) -> Result<tachyk_raft::rpc::RaftRpc, Box<dyn std::error::Error>> {
    let tls_ca = tls_options.tls_ca;
    let tls_cert = tls_options.tls_cert;
    let tls_key = tls_options.tls_key;
    let tls_server_name = tls_options.server_name;
    let timeout = std::time::Duration::from_secs(5);
    let requested: tachyk_security::KtlsMode = ktls.parse()?;
    let ktls_mode = requested.validate_startup(tachyk_security::KtlsCapabilities::probe())?;
    if require_mtls && (tls_ca.is_none() || tls_cert.is_none() || tls_key.is_none()) {
        return Err("--raft-mtls requires --tls-ca, --tls-cert, and --tls-key".into());
    }
    match (tls_ca, tls_cert, tls_key) {
        (Some(ca), Some(cert), Some(key)) => {
            let (client_config, _) =
                tachyk_security::build_reloadable_client_tls_config(ca, cert, key)?;
            Ok(tachyk_raft::rpc::send_one_shot_rpc_with_ktls(
                peer,
                &req,
                timeout,
                Some((client_config, tls_server_name)),
                ktls_mode,
            )
            .await?)
        }
        (None, None, None) => Ok(tachyk_raft::rpc::send_one_shot_rpc(peer, &req, timeout).await?),
        _ => Err(
            "Raft membership commands with mTLS require --tls-ca, --tls-cert, and --tls-key".into(),
        ),
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let _client_cert_rotator = match &cli.command {
        Commands::Agent { .. }
        | Commands::BenchAgent { .. }
        | Commands::Net { .. }
        | Commands::Svc { .. }
        | Commands::Get { .. }
        | Commands::Put { .. }
        | Commands::Delete { .. }
        | Commands::List { .. }
        | Commands::Watch { .. }
        | Commands::Node { .. }
        | Commands::Pod { .. }
        | Commands::Deploy { .. }
        | Commands::Apply { .. } => match (&cli.tls_ca, &cli.tls_cert, &cli.tls_key) {
            (Some(ca), Some(cert), Some(key)) => {
                let (cfg, resolver) =
                    tachyk_security::build_reloadable_client_tls_config(ca, cert, key)?;
                let rotator = tachyk_security::CertRotator::spawn(
                    resolver,
                    std::time::Duration::from_secs(30),
                    None,
                );
                tachyk_api::set_default_client_tls(Some((cfg, cli.tls_server_name.clone())));
                Some(rotator)
            }
            (None, None, None) => None,
            _ => {
                return Err(
                    "mTLS client connections require --tls-ca, --tls-cert, and --tls-key".into(),
                );
            }
        },
        _ => None,
    };
    match cli.command {
        Commands::Serve {
            listen,
            scheduler,
            durable_bindings,
            no_history,
            pin_cores,
            mlock,
            landlock,
            seccomp,
            no_dumpable,
            strict_kernel,
            apply_kernel_sysctls,
            host_firewall,
            host_firewall_ssh_ports,
            host_firewall_node_ports,
            host_firewall_peers,
            enable_io_uring,
            disable_io_uring,
            ktls,
            raft_mtls,
            raft_mtls_client_cert,
            raft_mtls_client_key,
            insecure_raft_plaintext,
            io_uring_net,
            node_id,
            raft_addr,
            peers,
            failure_domain,
            tls_client_ca,
            rbac,
            audit_log,
            no_audit_log,
            audit_log_max_size,
            audit_log_max_backups,
            audit_log_max_age,
            audit_policy_level,
            pod_security_default_level,
            pod_security_exempt_namespaces,
            default_seccomp_runtime_default,
            default_user_namespaces,
            k8s_http,
            k8s_tokens,
            k8s_token_file,
            allow_insecure_token_arg,
            allow_insecure_token_file_permissions,
            k8s_trust_proxy_headers,
            insecure_cleartext_http,
            oidc,
            cluster_cidr,
            node_cidr_mask_size,
            cni,
            cni_conf_dir,
            cni_bin_dir,
            gateway_bind,
            gateway_https_bind,
            acme_email,
            acme_directory,
            acme_staging,
            acme_domains,
            wg_auto_mesh,
            wg_relay,
            wg_relay_addr,
            encryption_provider_config,
            secrets_encryption_key_file,
            insecure_plaintext_secrets,
            s3_backup_endpoint,
            s3_backup_bucket,
            s3_backup_region,
            s3_backup_prefix,
            s3_backup_interval,
            s3_backup_retention,
            s3_backup_encryption_key_file,
            s3_backup_keep_last,
            s3_backup_keep_hourly,
            s3_backup_keep_daily,
            s3_backup_keep_weekly,
            s3_backup_object_lock_days,
            s3_backup_object_lock_mode,
            s3_credentials_file,
            multi_tenancy_isolation,
            s3_backup_ca_file,
            local_storage_path,
            enable_local_csi,
            audit_webhook_url,
            audit_otlp_endpoint,
            audit_s3_bucket,
            audit_s3_endpoint,
            audit_s3_region,
            audit_s3_prefix,
            audit_policy_file,
            spiffe_trust_domain,
            spiffe_svid_ttl,
            enable_pod_mtls,
            node_problem_detector,
            auto_remediation,
            remediation_max_unavailable,
            remediation_cooldown,
            remediation_heartbeat_timeout,
            remediation_drain_grace_secs,
            remediation_provider,
            remediation_webhook,
            remediation_dry_run,
            cloud_provider,
            openstack_clouds_file,
            openstack_cloud,
            openstack_region,
            remediation_max_unhealthy,
            remediation_probe_target,
        } => {
            let _ = node_problem_detector;
            let node_remediation_cfg = tachyk_compat::node_remediation::NodeRemediationConfig {
                enabled: auto_remediation,
                max_unavailable: tachyk_compat::node_remediation::MaxUnavailable::parse(
                    &remediation_max_unavailable,
                )?,
                cooldown: tachyk_compat::node_remediation::parse_duration_str(
                    &remediation_cooldown,
                )?,
                heartbeat_timeout: tachyk_compat::node_remediation::parse_duration_str(
                    &remediation_heartbeat_timeout,
                )?,
                drain_grace_period_secs: remediation_drain_grace_secs,
                provider: tachyk_compat::node_remediation::RemediationProviderKind::parse(
                    &remediation_provider,
                )?,
                webhook_url: remediation_webhook.clone(),
                dry_run: remediation_dry_run,
                max_unhealthy: tachyk_compat::node_remediation::MaxUnavailable::parse(
                    &remediation_max_unhealthy,
                )
                .map_err(|e| e.replace("max-unavailable", "remediation-max-unhealthy"))?,
                probe_target: match remediation_probe_target.clone() {
                    Some(t) if !t.trim().is_empty() => {
                        tachyk_compat::node_remediation::probe_socket_target(&t)?;
                        Some(t)
                    }
                    _ => None,
                },
                ..Default::default()
            };
            let OidcServeArgs {
                oidc_issuer_url,
                oidc_client_id,
                oidc_username_claim,
                oidc_username_prefix,
                oidc_groups_claim,
                oidc_groups_prefix,
                oidc_required_claims,
                oidc_ca_file,
            } = *oidc;
            if wg_relay && !wg_auto_mesh {
                return Err("--wg-relay requires --wg-auto-mesh".into());
            }
            let cni_settings = cni_settings_from_cli(cni, cni_conf_dir, cni_bin_dir)?;
            if cni_settings.mode.is_external() {
                eprintln!(
                    "cni: external mode active (conf_dir={}, bin_dir={}); built-in tachyk-net IPAM/overlay disabled",
                    cni_settings.conf_dir.display(),
                    cni_settings.bin_dir.display(),
                );
            }
            let fips = tachyk_security::validate_fips_startup()?;
            let ktls_caps = tachyk_security::KtlsCapabilities::probe();
            let requested_ktls: tachyk_security::KtlsMode = ktls.parse()?;
            let effective_ktls = requested_ktls.validate_startup(ktls_caps)?;
            let node_cidr_cfg =
                tachyk_compat::node_cidr::NodeCidrConfig::new(&cluster_cidr, node_cidr_mask_size)?;
            tachyk_compat::node_cidr::configure_node_cidrs(node_cidr_cfg);
            let caps = tachyk_api::probe_and_apply_process_tuning(mlock);
            if landlock {
                let mut extra_ro = Vec::new();
                if let Some(p) = &cli.tls_cert {
                    extra_ro.push(p.clone());
                }
                if let Some(p) = &cli.tls_key {
                    extra_ro.push(p.clone());
                }
                if let Some(p) = &tls_client_ca {
                    extra_ro.push(p.clone());
                }
                if let Some(p) = &encryption_provider_config {
                    extra_ro.push(p.clone());
                }
                if let Some(p) = &secrets_encryption_key_file {
                    extra_ro.push(p.clone());
                }
                if let Some(p) = &s3_backup_encryption_key_file {
                    extra_ro.push(p.clone());
                }
                if let Some(p) = &s3_credentials_file {
                    extra_ro.push(p.clone());
                }
                if let Some(p) = &oidc_ca_file {
                    extra_ro.push(p.clone());
                }
                if host_firewall {
                    extra_ro.extend(tachyk_net::host_firewall::host_firewall_landlock_paths());
                }
                let mut extra_rw = Vec::new();
                if let Some(p) = &audit_log
                    && let Some(parent) = p.parent()
                {
                    extra_rw.push(parent.to_path_buf());
                }
                let policy =
                    tachyk_api::LandlockPolicy::for_serve(cli.data_dir.clone(), extra_ro, extra_rw);
                let report = tachyk_api::apply_landlock_sandbox(&policy);
                tachyk_api::record_landlock_enforced("serve", report.enforced);
            }
            let use_io_uring = enable_io_uring && !disable_io_uring;
            if apply_kernel_sysctls {
                let results = tachyk_api::apply_kernel_hardening_sysctls(!use_io_uring);
                for r in &results {
                    if !r.applied {
                        eprintln!("kernel sysctl {}: {}", r.key, r.detail);
                    }
                }
            }
            if strict_kernel {
                let eval = tachyk_api::KernelSecurityInventory::probe().evaluate_strict();
                if !eval.passed {
                    return Err(format!(
                        "--strict-kernel refused startup; missing required Linux kernel security features:\n  - {}",
                        eval.failures.join("\n  - ")
                    )
                    .into());
                }
            }
            if no_dumpable || strict_kernel {
                let _ = tachyk_api::apply_process_non_dumpable();
            }
            if seccomp || strict_kernel {
                if let Err(errno) = tachyk_api::apply_mdwe() {
                    eprintln!(
                        "PR_SET_MDWE unavailable (errno {errno}); continuing with remaining hardening"
                    );
                }
                let profile = if !use_io_uring {
                    tachyk_api::SeccompProfile::for_serve_no_io_uring()
                } else {
                    tachyk_api::SeccompProfile::for_serve()
                };
                let report = tachyk_api::apply_seccomp_profile(&profile);
                tachyk_api::record_seccomp_enforced("serve", report.enforced);
                if strict_kernel && !report.enforced {
                    return Err(format!(
                        "--strict-kernel requires seccomp enforcement, but installation failed: {:?}",
                        report.reason
                    )
                    .into());
                }
            }
            let endpoint = Endpoint::parse(&listen)?;
            let kms = tachyk_wal::kms_from_env()?;
            let wal_cfg = tachyk_wal::WalConfig {
                pin_writer_core: pin_cores,
                enable_io_uring: use_io_uring,
                kms,
                ..tachyk_wal::WalConfig::default()
            };
            let (secrets_encryptor_opt, auto_secrets_key_path) =
                tachyk_security::SecretsEncryptor::from_cli_opts_or_default(
                    encryption_provider_config.as_deref(),
                    secrets_encryption_key_file.as_deref(),
                    &cli.data_dir,
                    insecure_plaintext_secrets,
                )?;
            if insecure_plaintext_secrets
                && encryption_provider_config.is_none()
                && secrets_encryption_key_file.is_none()
            {
                eprintln!(
                    "WARNING: --insecure-plaintext-secrets is set; Kubernetes Secrets will be stored in plaintext at rest"
                );
            } else if let Some(ref kp) = auto_secrets_key_path {
                eprintln!(
                    "secrets encryption at rest enabled by default (key file: {})",
                    kp.display()
                );
            }
            let secrets_encryptor = secrets_encryptor_opt.map(Arc::new);
            let cfg = StoreConfig {
                wal: wal_cfg,
                keep_history: !no_history,
                watch_capacity: 32_768,
                secrets_encryptor,
            };
            let store = Arc::new(Store::open(&cli.data_dir, cfg)?);
            let mut raft_shutdown_tx: Option<tokio::sync::oneshot::Sender<()>> = None;
            let mut raft_for_brake: Option<Arc<tachyk_raft::RaftNode>> = None;
            let mut raft_handle: Option<tokio::task::JoinHandle<()>> = None;
            let mut raft_exit_rx: Option<tokio::sync::oneshot::Receiver<String>> = None;
            let cert_poll_ms: u64 = std::env::var("TACHYK_CERT_POLL_MS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(2_000)
                .max(100);
            let cert_poll = std::time::Duration::from_millis(cert_poll_ms);
            let (ca_reload_tx, mut ca_reload_rx) = tokio::sync::watch::channel::<u64>(0);
            let mut api_cert_resolver: Option<Arc<tachyk_security::ReloadableCertResolver>> = None;
            let mut raft_cert_resolver: Option<Arc<tachyk_security::ReloadableCertResolver>> = None;
            let (tls_cfg, _cert_rotator, _raft_cert_rotator, raft_tls_cfg) =
                match (&cli.tls_cert, &cli.tls_key, &tls_client_ca) {
                    (Some(c), Some(k), Some(ca)) => {
                        let (cfg, resolver) =
                            tachyk_security::build_reloadable_server_tls_config(c, k, ca)?;
                        api_cert_resolver = Some(Arc::clone(&resolver));
                        let tx_cb = ca_reload_tx.clone();
                        let ca_dirs = [
                            cli.data_dir.join("pki"),
                            c.parent().unwrap_or(cli.data_dir.as_path()).to_path_buf(),
                            cli.data_dir.clone(),
                        ];
                        let serving_renew =
                            tachyk_security::serving_auto_renew_if_ca_available(c, &ca_dirs);
                        let rotator = tachyk_security::CertRotator::spawn_with_callback(
                            resolver,
                            cert_poll,
                            serving_renew,
                            Some(Arc::new(move |_| {
                                tx_cb.send_modify(|n| *n = n.wrapping_add(1));
                            })),
                        );
                        let (raft_tls, raft_rotator) = if node_id.is_some() && raft_addr.is_some() {
                            let raft_cert = if raft_mtls {
                                raft_mtls_client_cert.as_ref().unwrap_or(c)
                            } else {
                                c
                            };
                            let raft_key = if raft_mtls {
                                raft_mtls_client_key.as_ref().unwrap_or(k)
                            } else {
                                k
                            };
                            let (rcfg_client, r_resolver) =
                                tachyk_security::build_reloadable_client_tls_config(
                                    ca, raft_cert, raft_key,
                                )?;
                            raft_cert_resolver = Some(Arc::clone(&r_resolver));
                            // The API rotator is the only writer of the serving certificate.
                            // This watcher reloads that certificate from disk.
                            let r_rot =
                                tachyk_security::CertRotator::spawn(r_resolver, cert_poll, None);
                            (
                                Some(tachyk_raft::RaftTlsConfig {
                                    server_config: Arc::clone(&cfg),
                                    client_config: rcfg_client,
                                    server_name: "localhost".to_string(),
                                }),
                                Some(r_rot),
                            )
                        } else {
                            (None, None)
                        };
                        (Some(cfg), Some(rotator), raft_rotator, raft_tls)
                    }
                    (None, None, None) => (None, None, None, None),
                    _ => {
                        return Err(
                            "mTLS requires all three of --tls-cert, --tls-key, and --tls-client-ca"
                                .into(),
                        );
                    }
                };
            if raft_mtls
                && (cli.tls_cert.is_none() || cli.tls_key.is_none() || tls_client_ca.is_none())
            {
                return Err(
                    "--raft-mtls requires --tls-client-ca, --tls-cert, and --tls-key".into(),
                );
            }
            let rbac_eng = if rbac {
                Some(tachyk_security::RbacEngine::with_default_roles())
            } else {
                None
            };
            let audit = if no_audit_log {
                None
            } else {
                let audit_path = audit_log.unwrap_or_else(|| cli.data_dir.join("audit.jsonl"));
                let policy_level: tachyk_security::AuditPolicyLevel =
                    audit_policy_level.parse().map_err(|e: String| {
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
                    })?;
                let audit_cfg = tachyk_security::AuditLogConfig::new(audit_path)
                    .with_max_size_mb(audit_log_max_size)
                    .with_max_backups(audit_log_max_backups)
                    .with_max_age_days(audit_log_max_age)
                    .with_policy_level(policy_level);
                Some(tachyk_security::AuditLogger::open_with_config(audit_cfg)?)
            };
            let k8s_rbac = rbac_eng.clone();
            let security = if tls_cfg.is_some() || rbac_eng.is_some() || audit.is_some() {
                Some(ServerSecurity {
                    tls_config: tls_cfg.clone(),
                    rbac: rbac_eng,
                    audit,
                    ktls_mode: effective_ktls,
                })
            } else {
                None
            };
            let (io_uring_net_reactor, io_uring_net_probe) = tachyk_api::IoUringNetReactor::start(
                io_uring_net,
                tachyk_api::IoUringNetConfig::default(),
            );
            if io_uring_net != tachyk_api::IoUringNetMode::Off && io_uring_net_reactor.is_none() {
                eprintln!(
                    "tachyk: io_uring network receive unavailable ({}); falling back to tokio/epoll",
                    io_uring_net_probe.reason
                );
            }
            let mut active_raft: Option<Arc<tachyk_raft::RaftNode>> = None;
            let server = if let (Some(nid), Some(raddr)) = (node_id, raft_addr) {
                let peer_list = raft_cli::parse_peers(&peers, nid)?;
                let persisted_remote_peers =
                    tachyk_raft::storage::RaftStorage::open(&cli.data_dir)?
                        .persisted_peers
                        .is_some_and(|ps| ps.iter().any(|p| p.id != nid));
                let has_remote_peers =
                    peer_list.iter().any(|p| p.id != nid) || persisted_remote_peers;
                if has_remote_peers && raft_tls_cfg.is_none() {
                    if insecure_raft_plaintext {
                        eprintln!(
                            "tachyk: WARNING: --insecure-raft-plaintext is set; Raft peer RPCs are plaintext and unauthenticated. Configure --tls-cert, --tls-key, and --tls-client-ca so peers use mutual TLS."
                        );
                    } else {
                        return Err(
                            "Raft peer RPCs require mutual TLS: configure --tls-cert, --tls-key, and --tls-client-ca (or pass --insecure-raft-plaintext only on an isolated network)".into(),
                        );
                    }
                }
                let rcfg = tachyk_raft::RaftConfig {
                    node_id: nid,
                    data_dir: cli.data_dir.clone(),
                    raft_addr: raddr,
                    peers: peer_list,
                    heartbeat_interval_ms: 40,
                    election_timeout_min_ms: 150,
                    election_timeout_max_ms: 300,
                    max_batch_size: 256,
                    lease_duration_ms: 75,
                    max_in_flight_appends: 4,
                    ktls_mode: effective_ktls,
                };
                let raft =
                    tachyk_raft::RaftNode::open_with_tls(rcfg, Arc::clone(&store), raft_tls_cfg)?;
                if !insecure_raft_plaintext {
                    raft.require_peer_tls();
                }
                raft.set_io_uring_net(io_uring_net_reactor.clone());
                raft.attach_store_replicator(false);
                active_raft = Some(Arc::clone(&raft));
                let raft_listener = raft.bind_listener().map_err(|e| {
                    let kind = match &e {
                        tachyk_raft::RaftError::Io(io) => io.kind(),
                        _ => std::io::ErrorKind::Other,
                    };
                    std::io::Error::new(kind, format!("cannot bind Raft listener on {raddr}: {e}"))
                })?;
                let (rtx, rrx) = tokio::sync::oneshot::channel::<()>();
                let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<String>();
                raft_exit_rx = Some(exit_rx);
                let raft_bg = Arc::clone(&raft);
                let rh = tokio::spawn(async move {
                    // Report every exit, including panics and cancellation.
                    struct ReportExit(Option<tokio::sync::oneshot::Sender<String>>);
                    impl Drop for ReportExit {
                        fn drop(&mut self) {
                            if let Some(tx) = self.0.take() {
                                let _ = tx.send("Raft task terminated unexpectedly".to_string());
                            }
                        }
                    }
                    let mut report = ReportExit(Some(exit_tx));
                    let result = raft_bg
                        .run_with_listener(raft_listener, async {
                            let _ = rrx.await;
                        })
                        .await;
                    let message = match result {
                        Ok(()) => "Raft task stopped unexpectedly".to_string(),
                        Err(e) => format!("Raft task failed: {e}"),
                    };
                    if let Some(tx) = report.0.take() {
                        let _ = tx.send(message);
                    }
                });
                raft_shutdown_tx = Some(rtx);
                raft_handle = Some(rh);
                raft_for_brake = Some(Arc::clone(&raft));
                Server::bind_with_options(&endpoint, Arc::clone(&store), Some(raft), security)
                    .await?
                    .with_io_uring_net(io_uring_net_reactor.clone())
            } else {
                Server::bind_with_options(&endpoint, Arc::clone(&store), None, security)
                    .await?
                    .with_io_uring_net(io_uring_net_reactor.clone())
            };
            let bound = server.local_endpoint()?;
            let wr = store.wal_runtime();
            println!(
                "tachyk serve listening on {bound} (data_dir={}, raft={:?}, scheduler={scheduler}, durable_bindings={durable_bindings}, wal={}, io_uring_net={}, fallocate={}, reuseport={}, quickack={}, timerslack={}, mlock={}, fips={}, ktls={effective_ktls})",
                cli.data_dir.display(),
                node_id,
                wr.backend,
                if io_uring_net_reactor.is_some() {
                    "active"
                } else {
                    "tokio_epoll"
                },
                wr.fallocate_prealloc,
                caps.reuseport,
                caps.quickack,
                caps.timerslack_1ns,
                caps.mlock,
                fips.enabled
            );
            let _ = std::io::stdout().flush();

            {
                let domain = failure_domain::resolve_failure_domain(
                    failure_domain.as_deref(),
                    Some(&cli.data_dir),
                )?;
                if let Some(domain) = domain {
                    failure_domain::persist_failure_domain(&cli.data_dir, &domain)?;
                    // The node agent registers the control-plane node as `hostname -f`;
                    // fall back to the kernel hostname when that lookup fails.
                    let node_name = std::process::Command::new("hostname")
                        .arg("-f")
                        .output()
                        .ok()
                        .filter(|o| o.status.success())
                        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                        .filter(|h| !h.is_empty())
                        .or_else(|| {
                            std::fs::read_to_string("/proc/sys/kernel/hostname")
                                .ok()
                                .map(|h| h.trim().to_string())
                                .filter(|h| !h.is_empty())
                        });
                    if let Some(nid) = node_id {
                        failure_domain::spawn_member_metadata_publisher(
                            Arc::clone(&store),
                            failure_domain::MemberMetadata {
                                node_id: nid,
                                failure_domain: Some(domain.clone()),
                                node_name: node_name.clone(),
                            },
                        );
                    }
                    if let Some(name) = node_name {
                        failure_domain::spawn_node_zone_labeler(Arc::clone(&store), name, domain);
                    }
                }
            }
            let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
            if host_firewall {
                let ssh_ports = parse_host_firewall_ports(&host_firewall_ssh_ports)?;
                let node_port_range = parse_host_firewall_range(&host_firewall_node_ports)?;
                let mut peer_tcp_ports = vec![7443];
                if let Ok(addr) = listen.parse::<std::net::SocketAddr>()
                    && addr.port() != 6443
                    && !peer_tcp_ports.contains(&addr.port())
                {
                    peer_tcp_ports.push(addr.port());
                }
                if let Some(addr) = raft_addr
                    && addr.port() != 6443
                    && !(7500..=7599).contains(&addr.port())
                    && !peer_tcp_ports.contains(&addr.port())
                {
                    peer_tcp_ports.push(addr.port());
                }
                let mut local_addrs: Vec<std::net::SocketAddr> = Vec::new();
                if let Ok(addr) = listen.parse::<std::net::SocketAddr>() {
                    local_addrs.push(addr);
                }
                if let Some(addr) = raft_addr {
                    local_addrs.push(addr);
                }
                let collect = |raft: &Option<Arc<tachyk_raft::RaftNode>>| {
                    let raft_peers: Vec<std::net::SocketAddr> = raft
                        .as_ref()
                        .map(|r| r.peers().into_iter().map(|p| p.raft_addr).collect())
                        .unwrap_or_default();
                    let wg: Vec<std::net::SocketAddr> =
                        tachyk_net::peers_from_wg_mesh_store(&store, None)
                            .into_iter()
                            .map(|p| p.endpoint)
                            .collect();
                    tachyk_net::cluster_peer_set(
                        &raft_peers,
                        &local_addrs,
                        &wg,
                        &host_firewall_peers,
                    )
                };
                let initial_peers = collect(&active_raft);
                let fw_cfg = tachyk_net::HostFirewallConfig {
                    ssh_tcp_ports: ssh_ports,
                    node_port_range,
                    peer_tcp_ports,
                    cluster_peers: initial_peers.clone(),
                    ..Default::default()
                };
                tachyk_net::apply_host_firewall(&fw_cfg).map_err(|e| {
                    format!("--host-firewall could not install the nftables ruleset: {e}")
                })?;
                println!(
                    "tachyk host firewall active (inet tachyk_host_fw, default-deny inbound, cluster peers: {})",
                    initial_peers.len()
                );
                let fw_raft = active_raft.clone();
                let fw_store = Arc::clone(&store);
                let fw_local = local_addrs.clone();
                let fw_extra = host_firewall_peers.clone();
                let mut fw_stop = stop_tx.subscribe();
                tokio::spawn(async move {
                    let mut last = initial_peers;
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
                    loop {
                        tokio::select! {
                            _ = fw_stop.recv() => break,
                            _ = tick.tick() => {
                                let raft_peers: Vec<std::net::SocketAddr> = fw_raft
                                    .as_ref()
                                    .map(|r| r.peers().into_iter().map(|p| p.raft_addr).collect())
                                    .unwrap_or_default();
                                let wg: Vec<std::net::SocketAddr> =
                                    tachyk_net::peers_from_wg_mesh_store(&fw_store, None)
                                        .into_iter()
                                        .map(|p| p.endpoint)
                                        .collect();
                                let now = tachyk_net::cluster_peer_set(
                                    &raft_peers,
                                    &fw_local,
                                    &wg,
                                    &fw_extra,
                                );
                                if now != last {
                                    match tachyk_net::update_cluster_peers(&now) {
                                        Ok(()) => last = now,
                                        Err(e) => eprintln!("tachyk host firewall peer update failed: {e}"),
                                    }
                                }
                            }
                        }
                    }
                });
            }
            let mut bg_tasks = Vec::new();
            if let (Some(cert_p), Some(ca_p)) = (cli.tls_cert.clone(), tls_client_ca.clone()) {
                let st_rep = Arc::clone(&store);
                let raft_rep = active_raft.clone();
                let api_report_resolver = api_cert_resolver.clone();
                let raft_report_resolver = raft_cert_resolver.clone();
                let mut rx_stop_rep = stop_tx.subscribe();
                let node_label = node_id
                    .map(|id| format!("node-{id}"))
                    .unwrap_or_else(|| "standalone".to_string());
                let has_raft = raft_rep.is_some();
                bg_tasks.push(tokio::spawn(async move {
                    let mut tick = tokio::time::interval(cert_poll);
                    let mut last_payload: Option<Vec<u8>> = None;
                    loop {
                        tokio::select! {
                            _ = rx_stop_rep.recv() => break,
                            _ = ca_reload_rx.changed() => {}
                            _ = tick.tick() => {}
                        }
                        let state = st_rep
                            .get(tachyk_security::CLUSTER_CA_ROTATION_STATE_KEY.as_bytes())
                            .and_then(|e| {
                                serde_json::from_slice::<tachyk_security::CaRotationState>(&e.value)
                                    .ok()
                            });
                        let report_ca_dir = ca_p
                            .parent()
                            .map_or_else(|| ca_p.clone(), |d| d.to_path_buf());
                        let evaluated = match api_report_resolver.as_ref() {
                            Some(res) => tachyk_security::evaluate_loaded_node_ca_status(
                                &node_label,
                                "apiserver",
                                &report_ca_dir,
                                res.ca_bundle_fingerprints(),
                                &res.leaf_cert_der(),
                                state.as_ref(),
                            ),
                            None => tachyk_security::evaluate_node_ca_status(
                                &node_label,
                                "apiserver",
                                &ca_p,
                                &cert_p,
                                state.as_ref(),
                            ),
                        };
                        let Ok(status) = evaluated else {
                            continue;
                        };
                        let Ok(bytes) = serde_json::to_vec(&status) else {
                            continue;
                        };
                        let should_publish = last_payload.as_deref() != Some(bytes.as_slice())
                            || state.as_ref().is_some_and(|s| {
                                s.phase == tachyk_security::CaRotationPhase::Prepared
                            });
                        if !should_publish {
                            continue;
                        }
                        let key = tachyk_security::node_ca_status_key(
                            tachyk_security::CLUSTER_CA_ROTATION_NODES_PREFIX,
                            &node_label,
                            "apiserver",
                        );
                        let mut published = false;
                        if let Some(ref raft) = raft_rep {
                            if raft
                                .propose(
                                    tachyk_raft::RaftCommand::Put {
                                        key: bytes::Bytes::from(key.into_bytes()),
                                        value: bytes::Bytes::from(bytes.clone()),
                                    },
                                    false,
                                )
                                .await
                                .is_ok()
                            {
                                published = true;
                            }
                            if has_raft {
                                let raft_eval = match raft_report_resolver.as_ref() {
                                    Some(res) => tachyk_security::evaluate_loaded_node_ca_status(
                                        &node_label,
                                        "raft",
                                        &report_ca_dir,
                                        res.ca_bundle_fingerprints(),
                                        &res.leaf_cert_der(),
                                        state.as_ref(),
                                    )
                                    .unwrap_or_else(|_| status.clone()),
                                    None => {
                                        let mut rs = status.clone();
                                        rs.component = "raft".to_string();
                                        rs
                                    }
                                };
                                let mut raft_status = raft_eval;
                                raft_status.component = "raft".to_string();
                                if let Ok(rbytes) = serde_json::to_vec(&raft_status) {
                                    let rkey = tachyk_security::node_ca_status_key(
                                        tachyk_security::CLUSTER_CA_ROTATION_NODES_PREFIX,
                                        &node_label,
                                        "raft",
                                    );
                                    let _ = raft
                                        .propose(
                                            tachyk_raft::RaftCommand::Put {
                                                key: bytes::Bytes::from(rkey.into_bytes()),
                                                value: bytes::Bytes::from(rbytes),
                                            },
                                            false,
                                        )
                                        .await;
                                }
                            }
                        } else if st_rep.put(key.into_bytes(), bytes.clone()).is_ok() {
                            published = true;
                        }
                        if published {
                            last_payload = Some(bytes);
                        }
                    }
                }));
            }
            if scheduler {
                let mut rx1 = stop_tx.subscribe();
                bg_tasks.push(tokio::spawn(
                    Scheduler::new(Arc::clone(&store), SchedulerConfig { durable_bindings }).run(
                        async move {
                            let _ = rx1.recv().await;
                        },
                    ),
                ));
                let mut rx2 = stop_tx.subscribe();
                bg_tasks.push(tokio::spawn(
                    DeploymentReconciler::new(
                        Arc::clone(&store),
                        ReconcilerConfig {
                            durable: durable_bindings,
                        },
                    )
                    .run(async move {
                        let _ = rx2.recv().await;
                    }),
                ));
            }

            let audit_stream_dispatcher = if audit_webhook_url.is_some()
                || audit_otlp_endpoint.is_some()
                || audit_s3_bucket.is_some()
            {
                let policy = match &audit_policy_file {
                    Some(path) => tachyk_compat::audit_stream::AuditPolicy::from_file(path)
                        .map_err(|e| format!("audit policy error: {e}"))?,
                    None => tachyk_compat::audit_stream::AuditPolicy::default_policy(),
                };
                let webhook = audit_webhook_url.as_ref().map(|endpoint| {
                    tachyk_compat::audit_stream::WebhookSinkConfig {
                        endpoint: endpoint.clone(),
                        hmac_signing_key: tachyk_compat::audit_stream::read_env_or_file(
                            "TACHYK_AUDIT_WEBHOOK_HMAC_KEY",
                            "TACHYK_AUDIT_WEBHOOK_HMAC_KEY_FILE",
                        ),
                        bearer_credential: tachyk_compat::audit_stream::read_env_or_file(
                            "TACHYK_AUDIT_WEBHOOK_BEARER_TOKEN",
                            "TACHYK_AUDIT_WEBHOOK_BEARER_TOKEN_FILE",
                        ),
                    }
                });
                let otlp = audit_otlp_endpoint.as_ref().map(|endpoint| {
                    tachyk_compat::audit_stream::OtlpSinkConfig {
                        endpoint: endpoint.clone(),
                        bearer_credential: tachyk_compat::audit_stream::read_env_or_file(
                            "TACHYK_AUDIT_OTLP_BEARER_TOKEN",
                            "TACHYK_AUDIT_OTLP_BEARER_TOKEN_FILE",
                        ),
                    }
                });
                let s3 = audit_s3_bucket.as_ref().map(|bucket| {
                    tachyk_compat::audit_stream::S3SinkConfig {
                        bucket: bucket.clone(),
                        endpoint: audit_s3_endpoint.clone(),
                        region: audit_s3_region.clone(),
                        prefix: audit_s3_prefix.clone(),
                        gzip: true,
                        access_key_id: None,
                        secret_access_key: None,
                        session_token: None,
                    }
                });
                let cfg = tachyk_compat::audit_stream::AuditStreamConfig {
                    policy,
                    webhook,
                    otlp,
                    s3,
                    ..tachyk_compat::audit_stream::AuditStreamConfig::default()
                };
                let disp = tachyk_compat::audit_stream::AuditStreamDispatcher::spawn(cfg)
                    .map_err(|e| format!("failed to initialize SIEM audit streaming: {e}"))?;
                println!("tachyk SIEM audit log streaming enabled");
                Some(disp)
            } else {
                None
            };

            let wg_mesh_registry = if wg_auto_mesh {
                let relay_ep = wg_relay.then_some(wg_relay_addr);
                let reg = tachyk_net::wg_mesh::WgMeshRegistry::new(relay_ep);
                reg.sync_authorized_peers(&store);
                let reg_watch = Arc::clone(&reg);
                let st_watch = Arc::clone(&store);
                let mut rx_wg_watch = stop_tx.subscribe();
                bg_tasks.push(tokio::spawn(async move {
                    let mut stream = st_watch.watch(tachyk_net::wg_mesh::WG_MESH_PEERS_PREFIX);
                    loop {
                        tokio::select! {
                            _ = rx_wg_watch.recv() => break,
                            ev = stream.recv() => match ev {
                                Ok(_) => {
                                    reg_watch.sync_authorized_peers(&st_watch);
                                }
                                Err(tachyk_store::WatchError::Lagged(_)) => {
                                    reg_watch.sync_authorized_peers(&st_watch);
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }));
                if wg_relay {
                    let relay =
                        tachyk_net::wg_mesh::WgUdpRelay::bind(wg_relay_addr, Arc::clone(&reg))
                            .await?;
                    let bound_relay = relay.local_addr()?;
                    println!("tachyk wg-mesh UDP relay listening on {bound_relay}");
                    let mut rx_relay = stop_tx.subscribe();
                    bg_tasks.push(tokio::spawn(async move {
                        let _ = relay
                            .run(async move {
                                let _ = rx_relay.recv().await;
                            })
                            .await;
                    }));
                }
                Some(reg)
            } else {
                None
            };

            // Resolve static tokens before any listener starts, so an insecure
            // --k8s-token argument or an exposed token file is always rejected.
            let k8s_tokens = secret_input::resolve_k8s_tokens(
                &k8s_tokens,
                k8s_token_file.as_ref(),
                allow_insecure_token_arg,
                allow_insecure_token_file_permissions,
            )?;
            if let Some(k8s_addr) = k8s_http {
                let mut rx_k8s = stop_tx.subscribe();
                let st_k8s = Arc::clone(&store);
                {
                    // Publish the local Raft leader/quorum view for the remediation safety brake.
                    let brake_store = Arc::clone(&store);
                    let brake_raft = raft_for_brake.clone();
                    let mut rx_brake = stop_tx.subscribe();
                    bg_tasks.push(tokio::spawn(async move {
                        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
                        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        loop {
                            tokio::select! {
                                biased;
                                _ = rx_brake.recv() => break,
                                _ = ticker.tick() => {
                                    let now_ms = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map_or(0, |d| d.as_millis() as u64);
                                    let view = match &brake_raft {
                                        Some(raft) => {
                                            let st = raft.status();
                                            let role = st.role.to_string();
                                            let is_leader = role == "leader";
                                            tachyk_compat::node_remediation::RaftHealthView {
                                                mode: "raft".to_string(),
                                                has_leader: st.leader_id.is_some() || is_leader,
                                                has_quorum: if is_leader {
                                                    raft.has_valid_lease()
                                                } else {
                                                    st.leader_id.is_some()
                                                },
                                                role,
                                                updated_ms: now_ms,
                                            }
                                        }
                                        None => tachyk_compat::node_remediation::RaftHealthView {
                                            mode: "standalone".to_string(),
                                            role: "standalone".to_string(),
                                            has_leader: true,
                                            has_quorum: true,
                                            updated_ms: now_ms,
                                        },
                                    };
                                    tachyk_compat::node_remediation::publish_raft_health_view(
                                        &brake_store,
                                        &view,
                                    );
                                }
                            }
                        }
                    }));
                }
                let mut bearer_tokens = std::collections::HashMap::new();
                for pair in &k8s_tokens {
                    if let Some((tok, subj)) = pair.split_once('=')
                        && !tok.trim().is_empty()
                        && !subj.trim().is_empty()
                    {
                        bearer_tokens.insert(tok.trim().to_string(), subj.trim().to_string());
                    }
                }
                let parsed_spiffe_ttl = tachyk_security::parse_spiffe_duration(&spiffe_svid_ttl)?;
                let spiffe_ca = Arc::new(tachyk_security::SpiffeCa::load_or_init(
                    &cli.data_dir.join("spiffe"),
                    spiffe_trust_domain.clone(),
                    parsed_spiffe_ttl,
                )?);
                let oidc_auth = match (&oidc_issuer_url, &oidc_client_id) {
                    (Some(issuer), Some(client_id)) => {
                        let mut required_claims = Vec::with_capacity(oidc_required_claims.len());
                        for raw in &oidc_required_claims {
                            required_claims
                                .push(tachyk_security::OidcConfig::parse_required_claim(raw)?);
                        }
                        let mut oidc_cfg =
                            tachyk_security::OidcConfig::new(issuer.clone(), client_id.clone());
                        oidc_cfg.username_claim = oidc_username_claim.clone();
                        oidc_cfg.username_prefix = oidc_username_prefix.clone();
                        oidc_cfg.groups_claim = oidc_groups_claim.clone();
                        oidc_cfg.groups_prefix = oidc_groups_prefix.clone();
                        oidc_cfg.required_claims = required_claims;
                        oidc_cfg.ca_file = oidc_ca_file.clone();
                        Some(Arc::new(tachyk_security::OidcAuthenticator::new(oidc_cfg)?))
                    }
                    (Some(_), None) => {
                        return Err(
                            "--oidc-issuer-url requires --oidc-client-id to be specified".into(),
                        );
                    }
                    (None, Some(_)) => {
                        return Err(
                            "--oidc-client-id requires --oidc-issuer-url to be specified".into(),
                        );
                    }
                    (None, None) => None,
                };
                if k8s_trust_proxy_headers
                    && (cli.tls_cert.is_none() || cli.tls_key.is_none() || tls_client_ca.is_none())
                {
                    return Err(
                        "--k8s-trust-proxy-headers requires --tls-cert, --tls-key, and --tls-client-ca to verify the authenticating reverse proxy"
                            .into(),
                    );
                }
                let has_configured_tokens = !bearer_tokens.is_empty();
                let effective_k8s_auth = if k8s_rbac.is_some() || oidc_auth.is_some() {
                    let eng =
                        k8s_rbac.unwrap_or_else(tachyk_security::RbacEngine::with_default_roles);
                    Some(tachyk_compat::http_shim::HttpAuthConfig {
                        rbac: eng,
                        trust_remote_user: k8s_trust_proxy_headers,
                        bearer_tokens,
                        oidc: oidc_auth,
                    })
                } else {
                    None
                };
                if !insecure_cleartext_http
                    && (cli.tls_cert.is_none()
                        || cli.tls_key.is_none()
                        || tls_client_ca.is_none()
                        || effective_k8s_auth.is_none())
                {
                    return Err(
                        "--k8s-http requires TLS (--tls-cert, --tls-key, --tls-client-ca) and RBAC/authentication (--rbac or --oidc-issuer-url/--oidc-client-id). Pass --insecure-cleartext-http only for isolated local development or tests."
                            .into(),
                    );
                }
                if let Some(ca_path) = &tls_client_ca {
                    let ca_pem = std::fs::read_to_string(ca_path)?;
                    tachyk_compat::set_cluster_root_ca_pem(ca_pem);
                }
                // Optional client certificates are allowed only together with
                // the required RBAC/OIDC authenticator. The native API keeps
                // strict mutual TLS via tls_cfg.
                let (k8s_tls_cfg, _k8s_cert_rotator) = match (
                    &cli.tls_cert,
                    &cli.tls_key,
                    &tls_client_ca,
                    effective_k8s_auth.as_ref(),
                ) {
                    (Some(c), Some(k), Some(ca), Some(auth)) => {
                        let listener =
                            tachyk_compat::k8s_listener_tls::build_kubernetes_listener_tls(
                                c, k, ca, auth,
                            )?;
                        let rotator = tachyk_security::CertRotator::spawn(
                            listener.resolver(),
                            cert_poll,
                            None,
                        );
                        (Some(listener.server_config()), Some(rotator))
                    }
                    _ => (tls_cfg.clone(), None),
                };
                let k8s_scheme = if k8s_tls_cfg.is_some() {
                    "https"
                } else {
                    "http"
                };
                let k8s_cfg = tachyk_compat::http_shim::HttpShimConfig {
                    tls_config: k8s_tls_cfg,
                    ktls_mode: effective_ktls,
                    auth: effective_k8s_auth,
                    wg_mesh: wg_mesh_registry.clone(),
                    multi_tenancy_isolation,
                    local_storage: tachyk_compat::storage::LocalStorageConfig {
                        enabled: enable_local_csi,
                        root_dir: local_storage_path.clone(),
                        ..tachyk_compat::storage::LocalStorageConfig::default()
                    },
                    audit_stream: audit_stream_dispatcher.clone(),
                    spiffe_ca: Some(spiffe_ca),
                    enable_pod_mtls,
                    node_remediation: node_remediation_cfg.clone(),
                    io_uring_net: io_uring_net_reactor.clone(),
                    default_pod_security_level: pod_security_default_level.parse().map_err(
                        |e: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, e),
                    )?,
                    pod_security_exempt_namespaces: pod_security_exempt_namespaces.clone(),
                    default_seccomp_runtime_default,
                    default_user_namespaces: match default_user_namespaces
                        .trim()
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "auto" => tachyk_compat::http_shim::probe_user_namespaces_supported(),
                        "always" | "true" | "on" => true,
                        "never" | "false" | "off" => false,
                        other => {
                            return Err(format!(
                                "invalid --default-user-namespaces '{other}' (expected auto, always, or never)"
                            )
                            .into());
                        }
                    },
                    ..tachyk_compat::http_shim::HttpShimConfig::default()
                };
                let advertised_ip = tachyk_agent::detect_node_ip();
                let join_port = listen.rsplit_once(':').map(|(_, p)| p).unwrap_or("7443");
                // Bind before reporting so the message names the port the kernel assigned
                // when `--k8s-http` requests port 0, and so a bind failure stops startup.
                let k8s_listener = tokio::net::TcpListener::bind(k8s_addr)
                    .await
                    .map_err(|e| format!("failed to bind --k8s-http {k8s_addr}: {e}"))?;
                let k8s_bound = k8s_listener.local_addr().unwrap_or(k8s_addr);
                println!("tachyk k8s HTTP(S)/JSON shim listening on {k8s_scheme}://{k8s_bound}");
                if has_configured_tokens {
                    println!(
                        "Join worker node: tachyk join --url {advertised_ip}:{join_port} --token-file <token-file>"
                    );
                } else {
                    println!("Join worker node: tachyk join --url {advertised_ip}:{join_port}");
                }
                let cp_mode: tachyk_agent::cloud_metadata::CloudProviderMode =
                    cloud_provider.parse().map_err(|e: String| {
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
                    })?;
                if cp_mode == tachyk_agent::cloud_metadata::CloudProviderMode::OpenStack {
                    let os_cfg = tachyk_compat::openstack::OpenStackConfig::load(
                        openstack_clouds_file.as_deref(),
                        openstack_cloud.as_deref(),
                        openstack_region.as_deref(),
                    )?;
                    let keystone =
                        std::sync::Arc::new(tachyk_compat::openstack::KeystoneClient::new(os_cfg)?);
                    let nova =
                        std::sync::Arc::new(tachyk_compat::openstack::NovaClient::new(keystone));
                    println!("openstack Nova node lifecycle controller enabled");
                    bg_tasks.push(
                        tachyk_compat::openstack::spawn_openstack_node_lifecycle_controller(
                            std::sync::Arc::clone(&st_k8s),
                            nova,
                            std::time::Duration::from_secs(15),
                        ),
                    );
                }
                bg_tasks.push(tokio::spawn(async move {
                    if let Err(e) =
                        tachyk_compat::http_shim::serve_k8s_http_on_listener_with_config(
                            k8s_listener,
                            st_k8s,
                            k8s_cfg,
                            async move {
                                let _ = rx_k8s.recv().await;
                            },
                        )
                        .await
                    {
                        eprintln!("k8s-http server error: {e}");
                    }
                }));
            }
            match (&s3_backup_bucket, &s3_backup_interval) {
                (Some(bucket), Some(interval_str)) => {
                    let interval = tachyk_store::backup::parse_duration_str(interval_str)?;
                    let credentials = tachyk_store::backup::S3Credentials::resolve(
                        s3_credentials_file.as_deref(),
                    )?;
                    let encryption_key = match &s3_backup_encryption_key_file {
                        Some(p) => Some(tachyk_store::backup::BackupEncryptionKey::from_file(p)?),
                        None => None,
                    };
                    let tiered = s3_backup_keep_last.is_some()
                        || s3_backup_keep_hourly.is_some()
                        || s3_backup_keep_daily.is_some()
                        || s3_backup_keep_weekly.is_some();
                    let s3_backup_retention_policy = if tiered {
                        let policy = tachyk_store::backup::RetentionPolicy {
                            keep_last: s3_backup_keep_last,
                            keep_hourly: s3_backup_keep_hourly,
                            keep_daily: s3_backup_keep_daily,
                            keep_weekly: s3_backup_keep_weekly,
                        };
                        policy.validate()?;
                        Some(policy)
                    } else {
                        None
                    };
                    let s3_backup_object_lock = match s3_backup_object_lock_days {
                        Some(days) if days > 0 => Some((
                            tachyk_store::backup::ObjectLockMode::parse(
                                &s3_backup_object_lock_mode,
                            )?,
                            days,
                        )),
                        Some(_) => {
                            return Err(
                                "--s3-backup-object-lock-days must be greater than zero".into()
                            );
                        }
                        None => None,
                    };
                    let schedule_cfg = tachyk_store::backup::BackupScheduleConfig {
                        s3: tachyk_store::backup::S3ClientConfig {
                            endpoint: s3_backup_endpoint.clone(),
                            region: s3_backup_region.clone(),
                            force_path_style: None,
                            ca_file: s3_backup_ca_file.clone(),
                            ..tachyk_store::backup::S3ClientConfig::default()
                        },
                        bucket: bucket.clone(),
                        prefix: s3_backup_prefix.clone(),
                        interval,
                        retention: s3_backup_retention,
                        retention_policy: s3_backup_retention_policy,
                        object_lock: s3_backup_object_lock,
                        encryption_key,
                        cipher: tachyk_store::backup::BackupCipher::Aes256Gcm,
                        credentials,
                        extra_paths: Vec::new(),
                    };
                    println!(
                        "tachyk scheduled S3 backups active: bucket={} prefix={} interval={} retention={} encrypted={}",
                        bucket,
                        s3_backup_prefix,
                        interval_str,
                        s3_backup_retention,
                        s3_backup_encryption_key_file.is_some(),
                    );
                    bg_tasks.push(tachyk_store::backup::spawn_scheduled_backup_loop(
                        Arc::clone(&store),
                        cli.data_dir.clone(),
                        schedule_cfg,
                        stop_tx.subscribe(),
                    ));
                }
                (Some(_), None) => {
                    return Err("--s3-backup-bucket requires --s3-backup-interval".into());
                }
                (None, Some(_)) => {
                    return Err("--s3-backup-interval requires --s3-backup-bucket".into());
                }
                (None, None) => {}
            }

            if gateway_bind.is_some() || gateway_https_bind.is_some() {
                let gw_cfg = tachyk_net::GatewayProxyConfig {
                    http_bind: gateway_bind,
                    https_bind: gateway_https_bind,
                    ..tachyk_net::GatewayProxyConfig::default()
                };
                let challenges = Arc::new(tachyk_net::ChallengeStore::new());
                let resolver = Arc::new(tachyk_net::SniCertResolver::new(challenges));
                let gw_state = Arc::new(tachyk_net::GatewayProxyState::new(
                    Arc::clone(&store),
                    Arc::clone(&resolver),
                    &gw_cfg,
                ));
                if let Some(addr) = gateway_bind {
                    println!("tachyk Gateway API L7 HTTP proxy listening on http://{addr}");
                }
                if let Some(addr) = gateway_https_bind {
                    println!("tachyk Gateway API L7 HTTPS proxy listening on https://{addr}");
                }
                let mut rx_gw = stop_tx.subscribe();
                let gw_state_srv = Arc::clone(&gw_state);
                bg_tasks.push(tokio::spawn(async move {
                    if let Err(e) =
                        tachyk_net::serve_gateway_proxy(gw_cfg, gw_state_srv, async move {
                            let _ = rx_gw.recv().await;
                        })
                        .await
                    {
                        eprintln!("gateway proxy error: {e}");
                    }
                }));

                if acme_email.is_some()
                    || acme_directory.is_some()
                    || acme_staging
                    || !acme_domains.is_empty()
                {
                    let directory_url = acme_directory.unwrap_or_else(|| {
                        if acme_staging {
                            tachyk_net::LETS_ENCRYPT_STAGING_DIRECTORY.to_string()
                        } else {
                            tachyk_net::LETS_ENCRYPT_PRODUCTION_DIRECTORY.to_string()
                        }
                    });
                    let acme_cfg = tachyk_net::AcmeConfig {
                        directory_url,
                        email: acme_email,
                        node_id: format!("node-{}", node_id.unwrap_or(0)),
                        ..tachyk_net::AcmeConfig::default()
                    };
                    match tachyk_net::AcmeClient::new(
                        acme_cfg,
                        Arc::clone(&store),
                        Arc::clone(&resolver),
                        None,
                    ) {
                        Ok(client) => {
                            let client = Arc::new(client);
                            let st_acme = Arc::clone(&store);
                            let mut rx_acme = stop_tx.subscribe();
                            let domains: Vec<String> = acme_domains
                                .into_iter()
                                .map(|d| d.trim().to_string())
                                .filter(|d| !d.is_empty())
                                .collect();
                            bg_tasks.push(tokio::spawn(async move {
                                tachyk_net::run_acme_renewal_loop(
                                    client,
                                    domains,
                                    st_acme,
                                    std::time::Duration::from_secs(300),
                                    async move {
                                        let _ = rx_acme.recv().await;
                                    },
                                )
                                .await;
                            }));
                        }
                        Err(e) => eprintln!("acme client init error: {e}"),
                    }
                }
            }
            let mut rx_srv = stop_tx.subscribe();
            let stop_tx_sig = stop_tx.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = stop_tx_sig.send(());
            });

            let raft_failure = Arc::new(std::sync::Mutex::new(None::<String>));
            let reported_failure = Arc::clone(&raft_failure);
            server
                .serve(async move {
                    tokio::select! {
                        biased;
                        failure = async move {
                            match raft_exit_rx {
                                Some(rx) => rx.await.unwrap_or_else(|_| {
                                    "Raft task terminated unexpectedly".to_string()
                                }),
                                None => std::future::pending().await,
                            }
                        } => {
                            let mut slot = reported_failure
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            *slot = Some(failure);
                        }
                        _ = rx_srv.recv() => {}
                    }
                })
                .await?;
            let _ = stop_tx.send(());
            for t in bg_tasks {
                let _ = t.await;
            }
            if let Some(tx) = raft_shutdown_tx {
                let _ = tx.send(());
            }
            if let Some(h) = raft_handle {
                let _ = h.await;
            }
            let failure = raft_failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(failure) = failure {
                return Err(failure.into());
            }
            return Ok(());
        }
        Commands::Image { cmd } => match cmd {
            ImageCmd::Pull {
                reference,
                cache_dir,
                image_store,
                registry_mirror,
            } => {
                let store_mode = tachyk_agent::composefs::ImageStoreMode::parse(&image_store)?;
                let dir = cache_dir.unwrap_or_else(|| cli.data_dir.join("oci-cache"));
                let rootfs = tachyk_agent::oci_image::pull_image_with_mirror(
                    &reference,
                    &dir,
                    registry_mirror.as_deref(),
                )
                .await?;
                if store_mode != tachyk_agent::composefs::ImageStoreMode::Overlayfs
                    && let Some((_, cfs_img)) =
                        tachyk_agent::composefs::ensure_composefs_image_for_rootfs(&rootfs)
                {
                    println!(
                        "Pulled {reference} -> rootfs: {} (composefs erofs: {}, files={}, dedup={}, fsverity={})",
                        rootfs.display(),
                        cfs_img.erofs_path.display(),
                        cfs_img.manifest.total_files,
                        cfs_img.manifest.deduplicated_files,
                        cfs_img.manifest.fsverity_verified_files,
                    );
                } else {
                    println!("Pulled {reference} -> rootfs: {}", rootfs.display());
                }
            }
            ImageCmd::Export {
                references,
                output,
                cache_dir,
                registry_mirror,
            } => {
                let dir = cache_dir.unwrap_or_else(|| cli.data_dir.join("registry-cache"));
                let summary = tachyk_agent::registry_mirror::export_images_bundle(
                    &references,
                    &output,
                    &dir,
                    registry_mirror.as_deref(),
                )
                .await?;
                println!(
                    "Exported {} image(s) ({} verified blobs, {} bytes) -> {}",
                    summary.images_exported,
                    summary.blobs_exported,
                    summary.total_bytes,
                    summary.output_path.display(),
                );
            }
            ImageCmd::Import { bundle, cache_dir } => {
                let dir = cache_dir.unwrap_or_else(|| cli.data_dir.join("registry-cache"));
                let summary = tachyk_agent::registry_mirror::import_images_bundle(&bundle, &dir)?;
                println!(
                    "Imported {} image(s) ({} SHA-256 verified blobs, {} bytes) into {} [repos: {}]",
                    summary.images_imported,
                    summary.blobs_imported,
                    summary.total_bytes,
                    dir.display(),
                    summary.repositories.join(", "),
                );
            }
        },
        Commands::Registry { cmd } => match cmd {
            RegistryCmd::Serve {
                bind,
                cache_dir,
                max_cache_bytes,
                mirrors,
                offline,
            } => {
                let mut cfg = tachyk_agent::registry_mirror::RegistryMirrorConfig {
                    bind,
                    cache_dir: cache_dir.unwrap_or_else(|| cli.data_dir.join("registry-cache")),
                    max_cache_bytes,
                    offline,
                    ..Default::default()
                };
                for spec in mirrors {
                    let (host, upstream) = tachyk_agent::registry_mirror::parse_mirror_spec(&spec)?;
                    cfg.mirrors.insert(host, upstream);
                }
                tachyk_agent::registry_mirror::run_registry_mirror_until_ctrl_c(cfg).await?;
            }
        },
        Commands::Cert { cmd } => {
            let tls_opts = sec_cli::ClientTlsOpts {
                ca: cli.tls_ca.clone(),
                cert: cli.tls_cert.clone(),
                key: cli.tls_key.clone(),
                server_name: cli.tls_server_name.clone(),
            };
            sec_cli::run_cert_cmd(cmd, &cli.data_dir, cli.addr.as_deref(), &tls_opts).await?;
        }
        Commands::Kubeconfig {
            ca_dir,
            cell,
            server,
            context,
            out,
            merge,
        } => {
            sec_cli::run_kubeconfig_cmd(&cli.data_dir, ca_dir, cell, server, context, out, merge)?;
        }
        Commands::Spiffe { cmd } => {
            sec_cli::run_spiffe_cmd(&cli.data_dir, cmd)?;
        }
        Commands::Rbac { cmd } => {
            sec_cli::run_rbac_cmd(cmd)?;
        }
        Commands::Cell { cmd } => {
            cell_cli::run_cell_cmd(&cli.data_dir, cmd).await?;
        }
        Commands::Platform { cmd } => {
            platform_cli::run_platform_cmd(cmd)?;
        }
        Commands::Playground { cmd } => {
            playground_cli::run_playground_cmd(&cli.data_dir, cmd).await?;
        }
        Commands::Tenant { cmd } => {
            tenant_cli::run_tenant_cmd(cmd).await?;
        }
        Commands::Secrets { cmd } => {
            sec_cli::run_secrets_cmd(&cli.data_dir, cmd)?;
        }
        Commands::Apply {
            file,
            dry_run,
            durable,
        } => {
            let tls_opts = sec_cli::ClientTlsOpts {
                ca: cli.tls_ca.clone(),
                cert: cli.tls_cert.clone(),
                key: cli.tls_key.clone(),
                server_name: cli.tls_server_name.clone(),
            };
            sec_cli::run_apply_cmd(
                &cli.data_dir,
                cli.addr.as_deref(),
                &tls_opts,
                &file,
                dry_run,
                durable,
            )
            .await?;
        }
        Commands::BenchSecurity {
            threads,
            ops_per_thread,
            durable_ops_per_thread,
            manifests,
        } => {
            sec_cli::run_bench_security(threads, ops_per_thread, durable_ops_per_thread, manifests)
                .await?;
        }
        Commands::Node { cmd } => {
            sched_cli::run_node_cmd(&cli.data_dir, cli.addr.as_deref(), cmd).await?;
        }
        Commands::Pod { cmd } => {
            sched_cli::run_pod_cmd(&cli.data_dir, cli.addr.as_deref(), cmd).await?;
        }
        Commands::Deploy { cmd } => {
            sched_cli::run_deploy_cmd(&cli.data_dir, cli.addr.as_deref(), cmd).await?;
        }
        Commands::Agent {
            node,
            cpu_m,
            mem_mib,
            runtime,
            work_dir,
            heartbeat_ms,
            durable,
            seccomp,
            landlock,
            overlay_mode,
            overlay_interface,
            overlay_port,
            overlay_wg_key_file,
            pod_mtu,
            overlay_mtu,
            wg_auto_mesh,
            wg_relay,
            wg_relay_addr,
            cni,
            cni_conf_dir,
            cni_bin_dir,
            image_store,
            registry_mirror,
            local_storage_path,
            enable_local_csi,
            enable_gpu_cdi,
            gpu_cdi_dir,
            gpu_time_slicing_replicas,
            node_problem_detector,
            npd_interval_secs,
            npd_disk_pressure_pct,
            npd_memory_pressure_pct,
            npd_pid_pressure_pct,
            npd_oom_burst_threshold,
            cloud_provider,
            failure_domain,
            strict_kernel,
            apply_kernel_sysctls,
        } => {
            if apply_kernel_sysctls {
                let results = tachyk_api::apply_kernel_hardening_sysctls(true);
                for r in &results {
                    if !r.applied {
                        eprintln!("kernel sysctl {}: {}", r.key, r.detail);
                    }
                }
            }
            if strict_kernel {
                let eval = tachyk_api::KernelSecurityInventory::probe().evaluate_strict();
                if !eval.passed {
                    return Err(format!(
                        "--strict-kernel refused agent startup; missing required Linux kernel security features:\n  - {}",
                        eval.failures.join("\n  - ")
                    )
                    .into());
                }
                let _ = tachyk_api::apply_process_non_dumpable();
                let _ = tachyk_api::apply_mdwe();
            }
            let cp_mode: tachyk_agent::cloud_metadata::CloudProviderMode =
                cloud_provider.parse().map_err(|e: String| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
                })?;
            agent_cli::set_cloud_provider_cli(cp_mode);
            agent_cli::set_node_problem_detector_cli(
                tachyk_agent::node_problem_detector::NodeProblemDetectorConfig {
                    enabled: node_problem_detector,
                    check_interval: std::time::Duration::from_secs(npd_interval_secs.max(1)),
                    disk_pressure_threshold_pct: npd_disk_pressure_pct.min(100),
                    image_store_pressure_threshold_pct: npd_disk_pressure_pct.min(100),
                    memory_pressure_threshold_pct: npd_memory_pressure_pct.min(100),
                    pid_pressure_threshold_pct: npd_pid_pressure_pct.min(100),
                    oom_burst_threshold: npd_oom_burst_threshold,
                    ..Default::default()
                },
            );
            if enable_local_csi {
                let _ = tachyk_agent::csi::LocalPathCsiDriver::new(local_storage_path);
            }
            agent_cli::set_image_store_cli(tachyk_agent::composefs::ImageStoreMode::parse(
                &image_store,
            )?);
            agent_cli::set_registry_mirror_cli(registry_mirror);
            agent_cli::set_gpu_cli(build_gpu_config_from_cli(
                enable_gpu_cdi,
                gpu_cdi_dir,
                gpu_time_slicing_replicas,
            ));
            agent_cli::set_cni_cli(cni_settings_from_cli(cni, cni_conf_dir, cni_bin_dir)?);
            agent_cli::set_overlay_cli(overlay_settings_from_cli(
                overlay_mode,
                overlay_interface,
                overlay_port,
                overlay_wg_key_file,
                pod_mtu,
                overlay_mtu,
                None,
                wg_auto_mesh,
                wg_relay,
                wg_relay_addr,
            )?);
            let addr = cli
                .addr
                .ok_or("--addr <uds|tcp> is required for tachyk agent")?;
            let domain = failure_domain::resolve_failure_domain(failure_domain.as_deref(), None)?;
            if let Some(domain) = domain {
                let mut labels = std::collections::BTreeMap::new();
                labels.insert(failure_domain::ZONE_LABEL.to_string(), domain);
                agent_cli::run_agent_command_with_ip(
                    addr,
                    node,
                    None,
                    cpu_m,
                    mem_mib,
                    runtime,
                    work_dir,
                    heartbeat_ms,
                    durable,
                    seccomp,
                    landlock,
                    labels,
                )
                .await?;
            } else {
                agent_cli::run_agent_command(
                    addr,
                    node,
                    cpu_m,
                    mem_mib,
                    runtime,
                    work_dir,
                    heartbeat_ms,
                    durable,
                    seccomp,
                    landlock,
                )
                .await?;
            }
        }
        Commands::BenchAgent {
            pods,
            sequential,
            cmd,
            args,
        } => {
            let addr = cli
                .addr
                .ok_or("--addr <uds|tcp> is required for tachyk bench-agent")?;
            agent_cli::run_bench_agent(addr, pods, sequential, cmd, args).await?;
        }
        Commands::Svc { cmd } => {
            net_cli::run_svc_cmd(&cli.data_dir, cli.addr.as_deref(), cmd).await?;
        }
        Commands::Net {
            dns_bind,
            dns_upstream,
            dns_cache_size,
            proxy_bind,
            proxy_service,
            sockmap,
            ebpf_lb,
            ebpf_policy,
            xdp_nodeport,
            xdp_iface,
        } => {
            let addr = cli
                .addr
                .ok_or("--addr <uds|tcp> is required for tachyk net")?;
            net_cli::run_net_daemon(
                addr,
                dns_bind,
                dns_upstream,
                dns_cache_size,
                proxy_bind,
                proxy_service,
                sockmap,
                ebpf_lb,
                ebpf_policy,
                xdp_nodeport,
                xdp_iface,
            )
            .await?;
        }
        Commands::BenchNet {
            dns_addr,
            proxy_addr,
            dns_ops,
            threads,
            convergence_ops,
            rpc_ops,
            stream_mib,
        } => {
            let addr = cli
                .addr
                .ok_or("--addr <uds|tcp> is required for tachyk bench-net")?;
            net_cli::run_bench_net(
                addr,
                dns_addr,
                proxy_addr,
                dns_ops,
                threads,
                convergence_ops,
                rpc_ops,
                stream_mib,
            )
            .await?;
        }
        Commands::Join {
            url,
            token,
            token_file,
            allow_insecure_token_arg,
            allow_insecure_token_file_permissions,
            node_name,
            node_ip,
            runtime,
            work_dir,
            seccomp,
            landlock,
            labels,
            overlay_mode,
            overlay_interface,
            overlay_port,
            overlay_wg_key_file,
            pod_mtu,
            overlay_mtu,
            wg_auto_mesh,
            wg_relay,
            wg_relay_addr,
            cni,
            cni_conf_dir,
            cni_bin_dir,
            image_store,
            registry_mirror,
            local_storage_path,
            enable_local_csi,
            enable_gpu_cdi,
            gpu_cdi_dir,
            gpu_time_slicing_replicas,
            node_problem_detector,
            npd_interval_secs,
            npd_disk_pressure_pct,
            npd_memory_pressure_pct,
            npd_pid_pressure_pct,
            npd_oom_burst_threshold,
            cloud_provider,
            peer,
            node_id,
            raft_addr,
            raft_mtls,
            ktls,
            failure_domain,
        } => {
            let cp_mode: tachyk_agent::cloud_metadata::CloudProviderMode =
                cloud_provider.parse().map_err(|e: String| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
                })?;
            agent_cli::set_cloud_provider_cli(cp_mode);
            let failure_domain = failure_domain::resolve_failure_domain(
                failure_domain.as_deref(),
                Some(&cli.data_dir),
            )?;
            agent_cli::set_node_problem_detector_cli(
                tachyk_agent::node_problem_detector::NodeProblemDetectorConfig {
                    enabled: node_problem_detector,
                    check_interval: std::time::Duration::from_secs(npd_interval_secs.max(1)),
                    disk_pressure_threshold_pct: npd_disk_pressure_pct.min(100),
                    image_store_pressure_threshold_pct: npd_disk_pressure_pct.min(100),
                    memory_pressure_threshold_pct: npd_memory_pressure_pct.min(100),
                    pid_pressure_threshold_pct: npd_pid_pressure_pct.min(100),
                    oom_burst_threshold: npd_oom_burst_threshold,
                    ..Default::default()
                },
            );
            if enable_local_csi {
                let _ = tachyk_agent::csi::LocalPathCsiDriver::new(local_storage_path);
            }
            agent_cli::set_image_store_cli(tachyk_agent::composefs::ImageStoreMode::parse(
                &image_store,
            )?);
            agent_cli::set_registry_mirror_cli(registry_mirror);
            agent_cli::set_gpu_cli(build_gpu_config_from_cli(
                enable_gpu_cdi,
                gpu_cdi_dir,
                gpu_time_slicing_replicas,
            ));
            agent_cli::set_cni_cli(cni_settings_from_cli(cni, cni_conf_dir, cni_bin_dir)?);
            agent_cli::set_overlay_cli(overlay_settings_from_cli(
                overlay_mode,
                overlay_interface,
                overlay_port,
                overlay_wg_key_file,
                pod_mtu,
                overlay_mtu,
                node_ip.as_deref(),
                wg_auto_mesh,
                wg_relay,
                wg_relay_addr,
            )?);
            let token = secret_input::resolve_secret(&secret_input::SecretSources {
                arg_flag: "--token",
                file_flag: "--token-file",
                env_var: "TACHYK_JOIN_TOKEN",
                arg_values: token.as_slice(),
                file: token_file.as_deref(),
                allow_insecure_arg: allow_insecure_token_arg,
                allow_insecure_file_permissions: allow_insecure_token_file_permissions,
            })?;
            if let Some(target_url) = url {
                let clean_addr = target_url
                    .trim()
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .trim_start_matches("tachyk://")
                    .to_string();
                let effective_ip = node_ip.unwrap_or_else(tachyk_agent::detect_node_ip);
                let effective_name = node_name.unwrap_or_else(|| {
                    std::env::var("HOSTNAME")
                        .ok()
                        .filter(|h| !h.trim().is_empty())
                        .unwrap_or_else(|| format!("worker-{}", effective_ip.replace('.', "-")))
                });
                if token.as_deref().is_some_and(|t| !t.is_empty()) {
                    println!(
                        "joining worker {effective_name} ({effective_ip}) to {clean_addr} with token"
                    );
                }
                let mut parsed_labels = std::collections::BTreeMap::new();
                for item in &labels {
                    let (k, v) = item
                        .split_once('=')
                        .ok_or_else(|| format!("invalid --label '{item}': expected KEY=VALUE"))?;
                    parsed_labels.insert(k.to_string(), v.to_string());
                }
                if let Some(domain) = &failure_domain {
                    parsed_labels.insert(failure_domain::ZONE_LABEL.to_string(), domain.clone());
                }
                agent_cli::run_agent_command_with_ip(
                    clean_addr,
                    effective_name,
                    Some(effective_ip),
                    None,
                    None,
                    runtime,
                    work_dir,
                    5_000,
                    false,
                    seccomp,
                    landlock,
                    parsed_labels,
                )
                .await?;
            } else if let (Some(peer), Some(node_id)) = (peer, node_id) {
                let member_addr = raft_addr.unwrap_or_else(|| {
                    let port = 7500u16.saturating_add(node_id as u16);
                    let ip: std::net::IpAddr = tachyk_agent::detect_node_ip()
                        .parse()
                        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
                    std::net::SocketAddr::new(ip, port)
                });
                let resp = send_membership_rpc(
                    MembershipTls {
                        tls_ca: cli.tls_ca.as_deref(),
                        tls_cert: cli.tls_cert.as_deref(),
                        tls_key: cli.tls_key.as_deref(),
                        server_name: cli.tls_server_name.as_str(),
                    },
                    raft_mtls,
                    &ktls,
                    peer,
                    tachyk_raft::rpc::RaftRpc::MembershipChangeReq {
                        add: true,
                        node_id,
                        raft_addr: Some(member_addr),
                    },
                )
                .await?;
                match resp {
                    tachyk_raft::rpc::RaftRpc::MembershipChangeResp { ok: true, .. } => {
                        println!(
                            "joined node_id={node_id} raft_addr={member_addr} via peer={peer}"
                        );
                        if let Some(domain) = &failure_domain {
                            failure_domain::persist_failure_domain(&cli.data_dir, domain)?;
                            println!(
                                "failure domain {domain} saved to {}; the server publishes it as Raft member metadata when started with the same --data-dir",
                                cli.data_dir
                                    .join(failure_domain::FAILURE_DOMAIN_FILE)
                                    .display()
                            );
                        }
                    }
                    tachyk_raft::rpc::RaftRpc::MembershipChangeResp {
                        ok: false, error, ..
                    } => {
                        return Err(format!("join failed: {error}").into());
                    }
                    other => return Err(format!("unexpected raft response: {other:?}").into()),
                }
            } else {
                return Err("specify either --url <control-plane:port> for worker join or --peer <addr> --node-id <id> for Raft join".into());
            }
        }
        Commands::Leave {
            node_id,
            peer,
            raft_mtls,
            ktls,
        } => {
            let resp = send_membership_rpc(
                MembershipTls {
                    tls_ca: cli.tls_ca.as_deref(),
                    tls_cert: cli.tls_cert.as_deref(),
                    tls_key: cli.tls_key.as_deref(),
                    server_name: cli.tls_server_name.as_str(),
                },
                raft_mtls,
                &ktls,
                peer,
                tachyk_raft::rpc::RaftRpc::MembershipChangeReq {
                    add: false,
                    node_id,
                    raft_addr: None,
                },
            )
            .await?;
            match resp {
                tachyk_raft::rpc::RaftRpc::MembershipChangeResp { ok: true, .. } => {
                    println!("removed node_id={node_id} via peer={peer}");
                }
                tachyk_raft::rpc::RaftRpc::MembershipChangeResp {
                    ok: false, error, ..
                } => {
                    return Err(format!("leave failed: {error}").into());
                }
                other => return Err(format!("unexpected raft response: {other:?}").into()),
            }
        }
        Commands::Autoscaler { cmd } => {
            autoscaler_cli::run_autoscaler_cmd(cmd).await?;
        }
        Commands::Cluster { cmd } => {
            raft_cli::run_cluster_cmd(cli.addr.as_deref(), cmd).await?;
        }
        Commands::Maintenance { cmd } => {
            let tls = upgrade::UpgradeTls {
                ca: cli.tls_ca.clone(),
                cert: cli.tls_cert.clone(),
                key: cli.tls_key.clone(),
                server_name: cli.tls_server_name.clone(),
            };
            upgrade::with_upgrade_tls(
                tls,
                maintenance::run_maintenance_cmd(&cli.data_dir, cli.addr.as_deref(), cmd),
            )
            .await?;
        }
        Commands::Upgrade { cmd } => {
            upgrade::run_upgrade_cmd(&cli.data_dir, cli.addr.as_deref(), cmd).await?;
        }
        Commands::Verify(args) => {
            verify_cli::run_verify_cmd(args)?;
        }
        Commands::BenchRaft {
            addrs,
            write_ops,
            read_ops,
            threads,
            value_size,
        } => {
            raft_cli::run_bench_raft(addrs, write_ops, read_ops, threads, value_size).await?;
        }
        Commands::BenchScheduler {
            nodes,
            pods,
            durable,
        } => {
            sched_cli::run_bench_scheduler(cli.addr.as_deref(), nodes, pods, durable).await?;
        }
        Commands::Put {
            key,
            value,
            no_wait,
        } => {
            if let Some(addr) = &cli.addr {
                let mut client = Client::connect(&Endpoint::parse(addr)?).await?;
                let (rev, dur) = client
                    .put(key.as_bytes(), value.as_bytes(), !no_wait)
                    .await?;
                println!("OK key={key} rev={rev} durable_rev={dur}");
            } else {
                let store = Store::open(&cli.data_dir, StoreConfig::default())?;
                let receipt = store.put(key.clone(), value)?;
                if !no_wait {
                    store.wait_durable_blocking(receipt.revision)?;
                }
                println!(
                    "OK key={key} rev={} durable_rev={}",
                    receipt.revision,
                    store.durable_revision()
                );
            }
        }
        Commands::Get { key, revision } => {
            let entry = if let Some(addr) = &cli.addr {
                let mut client = Client::connect(&Endpoint::parse(addr)?).await?;
                match revision {
                    Some(rev) => client.get_at_revision(key.as_bytes(), rev).await?,
                    None => client.get(key.as_bytes()).await?,
                }
            } else {
                let store = Store::open(&cli.data_dir, StoreConfig::default())?;
                match revision {
                    Some(rev) => store.get_at_revision(key.as_bytes(), rev),
                    None => store.get(key.as_bytes()),
                }
            };
            match entry {
                Some(e) => {
                    let val = String::from_utf8_lossy(&e.value);
                    println!(
                        "{val}\n(rev={} create_rev={} version={})",
                        e.mod_revision, e.create_revision, e.version
                    );
                }
                None => {
                    eprintln!("NOT_FOUND key={key}");
                    std::process::exit(2);
                }
            }
        }
        Commands::Delete { key, no_wait } => {
            if let Some(addr) = &cli.addr {
                let mut client = Client::connect(&Endpoint::parse(addr)?).await?;
                match client.delete(key.as_bytes(), !no_wait).await? {
                    Some((rev, dur)) => {
                        println!("DELETED key={key} rev={rev} durable_rev={dur}");
                    }
                    None => println!("NOT_FOUND key={key}"),
                }
            } else {
                let store = Store::open(&cli.data_dir, StoreConfig::default())?;
                match store.delete(key.as_bytes())? {
                    Some(receipt) => {
                        if !no_wait {
                            store.wait_durable_blocking(receipt.revision)?;
                        }
                        println!(
                            "DELETED key={key} rev={} durable_rev={}",
                            receipt.revision,
                            store.durable_revision()
                        );
                    }
                    None => println!("NOT_FOUND key={key}"),
                }
            }
        }
        Commands::List { prefix } => {
            let entries = if let Some(addr) = &cli.addr {
                let mut client = Client::connect(&Endpoint::parse(addr)?).await?;
                client.list_prefix(prefix.as_bytes()).await?
            } else {
                let store = Store::open(&cli.data_dir, StoreConfig::default())?;
                store.list_prefix(prefix.as_bytes())
            };
            for e in &entries {
                let k = String::from_utf8_lossy(&e.key);
                let v = String::from_utf8_lossy(&e.value);
                println!("{k}\t{v}\t(rev={} v={})", e.mod_revision, e.version);
            }
            println!("--- {} entries ---", entries.len());
        }
        Commands::Watch { prefix, count } => {
            let Some(addr) = &cli.addr else {
                return Err(
                    "watch requires --addr <endpoint> to connect to a running tachyk serve".into(),
                );
            };
            let client = Client::connect(&Endpoint::parse(addr)?).await?;
            let mut stream = client.watch(prefix.as_bytes()).await?;
            let mut seen = 0usize;
            loop {
                let ev = stream.recv().await?;
                let kind = match ev.kind {
                    WatchEventKind::Put => "PUT",
                    WatchEventKind::Delete => "DELETE",
                };
                let k = String::from_utf8_lossy(&ev.key);
                let v = ev
                    .value
                    .as_deref()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default();
                println!("{kind}\trev={}\t{k}\t{v}", ev.revision);
                seen += 1;
                if count > 0 && seen >= count {
                    break;
                }
            }
        }
        Commands::Doctor {
            format,
            api,
            strict,
            security,
            profile,
            fail_on,
            baseline,
            compare,
            allowlist,
            output,
        } => {
            if security {
                let ctx = doctor_security::SecurityContext::discover(
                    explicit_data_dir(&cli.data_dir),
                    api,
                    cli.tls_cert.clone(),
                );
                let code = doctor_security::run(&ctx, &format, strict)?;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            if let Some(profile) = profile {
                if baseline.is_some() || compare.is_some() {
                    return Err("--profile cannot be combined with --baseline or --compare".into());
                }
                doctor_hardening::run_profile(doctor_hardening::ProfileOptions {
                    profile,
                    format,
                    fail_on: fail_on.unwrap_or_else(|| "fail".to_string()),
                    data_dir: explicit_data_dir(&cli.data_dir),
                    api,
                    tls_ca: cli.tls_ca.clone(),
                })
                .await?;
                return Ok(());
            }
            let opts = doctor_cli::DoctorOptions {
                format,
                data_dir: explicit_data_dir(&cli.data_dir),
                addr: cli.addr.clone(),
                api,
                strict,
                tls_ca: cli.tls_ca.clone(),
                tls_cert: cli.tls_cert.clone(),
                tls_key: cli.tls_key.clone(),
                tls_server_name: Some(cli.tls_server_name.clone()),
            };
            if baseline.is_some() || compare.is_some() {
                let code = doctor_baseline::run(
                    &opts,
                    &doctor_baseline::BaselineOptions {
                        baseline,
                        compare,
                        allowlist,
                        output,
                    },
                )
                .await?;
                if code != 0 {
                    std::process::exit(code);
                }
            } else {
                if allowlist.is_some() || output.is_some() {
                    return Err(
                        "--allowlist and --output are only valid together with --compare".into(),
                    );
                }
                doctor_cli::run_doctor(opts).await?;
            }
        }
        Commands::SupportBundle {
            output,
            api,
            since,
            no_redact,
            mask_ips,
        } => {
            support_bundle::run_support_bundle(support_bundle::SupportBundleOptions {
                output,
                data_dir: explicit_data_dir(&cli.data_dir),
                api,
                since,
                no_redact,
                mask_ips,
                tls_ca: cli.tls_ca.clone(),
                tls_cert: cli.tls_cert.clone(),
                tls_key: cli.tls_key.clone(),
            })
            .await?;
        }
        Commands::Status { format } => {
            if format == "json" {
                let tls = sec_cli::ClientTlsOpts {
                    ca: cli.tls_ca.clone(),
                    cert: cli.tls_cert.clone(),
                    key: cli.tls_key.clone(),
                    server_name: cli.tls_server_name.clone(),
                };
                failure_domain::run_status_json(
                    cli.addr.as_deref(),
                    &cli.data_dir,
                    explicit_data_dir(&cli.data_dir).is_some() || cli.addr.is_none(),
                    &tls,
                )
                .await?;
                return Ok(());
            } else if format != "text" {
                return Err(
                    format!("unsupported --format '{format}' (expected 'text' or 'json')").into(),
                );
            }
            let (label, st) = if let Some(addr) = &cli.addr {
                let mut client = Client::connect(&Endpoint::parse(addr)?).await?;
                (addr.clone(), client.status().await?)
            } else {
                let store = Store::open(&cli.data_dir, StoreConfig::default())?;
                (cli.data_dir.display().to_string(), store.status())
            };
            println!("target:               {label}");
            println!("revision:             {}", st.revision);
            println!("durable_revision:     {}", st.durable_revision);
            println!("live_keys:            {}", st.live_keys);
            println!("shards:               {}", st.shard_count);
            println!("wal_bytes:            {}", st.wal_bytes);
            println!("snapshot_revision:    {}", st.snapshot_revision);
            println!("recovered_wal_frames: {}", st.recovery.replayed_wal_entries);
            println!("truncated_tail_bytes: {}", st.recovery.truncated_tail_bytes);
            let caps = tachyk_api::probe_and_apply_process_tuning(false);
            if cli.addr.is_none() {
                let store = Store::open(&cli.data_dir, StoreConfig::default())?;
                let wr = store.wal_runtime();
                println!("wal_backend:          {}", wr.backend);
                println!("fallocate_prealloc:   {}", wr.fallocate_prealloc);
            }
            println!("allocator:            mimalloc");
            if cli.addr.is_none()
                && let Ok(store) = Store::open(&cli.data_dir, StoreConfig::default())
            {
                match tachyk_compat::node_remediation::load_brake_state(&store) {
                    Some(brake) => {
                        println!(
                            "remediation_brake:    {} (RemediationPaused={}, reason={})",
                            if brake.paused { "paused" } else { "active" },
                            brake.status,
                            brake.reason
                        );
                        println!(
                            "remediation_unhealthy: {} of {} node(s)",
                            brake.unhealthy_nodes, brake.total_nodes
                        );
                        if brake.paused {
                            println!("remediation_brake_msg: {}", brake.message);
                        }
                    }
                    None => println!(
                        "remediation_brake:    not evaluated (automatic remediation disabled or not started)"
                    ),
                }
            }
            println!(
                "os_capabilities:      cpus={} reuseport={} quickack={} timerslack_1ns={} core_pinning={} thp_madvise={}",
                caps.cpu_count,
                caps.reuseport,
                caps.quickack,
                caps.timerslack_1ns,
                caps.core_pinning,
                caps.thp_madvise
            );
        }
        Commands::Backup { dest, cmd } => {
            if let Some(sub) = cmd {
                backup_cli::run_backup_cmd(&cli.data_dir, sub).await?;
            } else if let Some(dest) = dest {
                let backend = tachyk_wal::pitr::open_backend_from_uri(&dest)?;
                let summary =
                    tachyk_wal::pitr::archive_data_dir(&cli.data_dir, backend.as_ref()).await?;
                println!(
                    "backup complete dest={dest} snapshot_rev={:?} wal_records={} max_rev={}",
                    summary.archived_snapshot_rev,
                    summary.archived_wal_records,
                    summary.max_archived_rev
                );
            } else {
                return Err(
                    "specify a backup subcommand (create|list|prune|keygen) or --dest <uri>".into(),
                );
            }
        }
        Commands::Restore {
            source,
            src,
            target_rev,
            target_time,
            encrypt_key_file,
            force,
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            s3_ca_file,
            json,
        } => {
            if let Some(source) = source {
                backup_cli::run_restore_cmd(
                    &cli.data_dir,
                    source,
                    encrypt_key_file,
                    force,
                    s3_endpoint,
                    s3_region,
                    s3_credentials_file,
                    s3_path_style,
                    s3_ca_file,
                    json,
                )
                .await?;
            } else if let Some(src) = src {
                let backend = tachyk_wal::pitr::open_backend_from_uri(&src)?;
                let summary = if let Some(ts) = target_time {
                    tachyk_wal::pitr::restore_to_timestamp(backend.as_ref(), &cli.data_dir, &ts)
                        .await?
                } else {
                    let rev = target_rev.unwrap_or(u64::MAX);
                    tachyk_wal::pitr::restore_to_revision(backend.as_ref(), &cli.data_dir, rev)
                        .await?
                };
                println!(
                    "restore complete src={src} data_dir={} snapshot_rev={} wal_records={} max_rev={}",
                    cli.data_dir.display(),
                    summary.restored_snapshot_rev,
                    summary.replayed_wal_records,
                    summary.restored_max_rev
                );
            } else {
                return Err("specify a backup <source> path/URI or --src <pitr-uri>".into());
            }
        }
        Commands::Dr { cmd } => {
            let tls = sec_cli::ClientTlsOpts {
                ca: cli.tls_ca.clone(),
                cert: cli.tls_cert.clone(),
                key: cli.tls_key.clone(),
                server_name: cli.tls_server_name.clone(),
            };
            dr_cli::run_dr_cmd(cmd, &cli.data_dir, &tls).await?;
        }
        Commands::Rollback { cmd } => {
            let tls = sec_cli::ClientTlsOpts {
                ca: cli.tls_ca.clone(),
                cert: cli.tls_cert.clone(),
                key: cli.tls_key.clone(),
                server_name: cli.tls_server_name.clone(),
            };
            rollback_cli::run_rollback_cmd(cmd, cli.addr.as_deref(), &cli.data_dir, &tls).await?;
        }
        Commands::Migrate { cmd } => {
            let tls = sec_cli::ClientTlsOpts {
                ca: cli.tls_ca.clone(),
                cert: cli.tls_cert.clone(),
                key: cli.tls_key.clone(),
                server_name: cli.tls_server_name.clone(),
            };
            migrate_cli::run_migrate(cmd, &cli.data_dir, cli.addr.as_deref(), &tls).await?;
        }
        Commands::Replay {
            wal_dir,
            from_rev,
            to_rev,
            from_time,
            to_time,
            filter_prefix,
            format,
            export_snapshot,
        } => {
            if format != "table" && format != "json" {
                return Err(format!(
                    "unsupported --format '{format}' (expected 'table' or 'json')"
                )
                .into());
            }
            let from_time_unix_secs = match from_time {
                Some(ref s) => Some(tachyk_wal::pitr::parse_rfc3339_unix_secs(s)?),
                None => None,
            };
            let to_time_unix_secs = match to_time {
                Some(ref s) => Some(tachyk_wal::pitr::parse_rfc3339_unix_secs(s)?),
                None => None,
            };
            let dir = wal_dir.as_deref().unwrap_or(&cli.data_dir);
            let kms = tachyk_wal::kms_from_env()?;
            let report = tachyk_wal::replay::replay_dir(
                dir,
                &tachyk_wal::replay::ReplayOptions {
                    from_rev,
                    to_rev,
                    from_time_unix_secs,
                    to_time_unix_secs,
                    filter_prefix,
                    export_snapshot,
                    kms,
                },
            )?;
            if format == "json" {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", tachyk_wal::replay::format_replay_table(&report));
            }
        }
        Commands::Snapshot => {
            let stats = if let Some(addr) = &cli.addr {
                let mut client = Client::connect(&Endpoint::parse(addr)?).await?;
                client.snapshot().await?
            } else {
                let store = Store::open(&cli.data_dir, StoreConfig::default())?;
                store.snapshot()?
            };
            println!(
                "SNAPSHOT rev={} entries={} snapshot_bytes={} wal_bytes_after={}",
                stats.snapshot_rev, stats.entry_count, stats.snapshot_bytes, stats.wal_bytes_after
            );
        }
        Commands::Dev {
            name,
            port,
            detach,
            ephemeral,
            apply,
            wait_ready,
            kubeconfig,
            no_kubeconfig_merge,
            action,
        } => {
            let explicit_data_dir = if std::env::args_os().any(|a| {
                let s = a.to_string_lossy();
                s == "--data-dir" || s.starts_with("--data-dir=")
            }) || std::env::var_os("TACHYK_DATA_DIR")
                .is_some_and(|v| !v.is_empty())
            {
                Some(cli.data_dir.clone())
            } else {
                None
            };
            dev_cli::run_dev_cmd(
                dev_cli::DevTopFlags {
                    name,
                    port,
                    detach,
                    ephemeral,
                    apply,
                    wait_ready,
                    kubeconfig,
                    no_kubeconfig_merge,
                    explicit_data_dir,
                },
                action,
            )
            .await?;
        }
        Commands::Bench {
            ops,
            threads,
            value_size,
            durable_ops,
            baseline_ops,
            json,
        } => {
            if let Some(addr) = &cli.addr {
                run_remote_bench(
                    &Endpoint::parse(addr)?,
                    ops,
                    threads.max(1),
                    value_size,
                    durable_ops,
                    json,
                )
                .await?;
            } else {
                run_local_bench(
                    ops,
                    threads.max(1),
                    value_size,
                    durable_ops,
                    baseline_ops,
                    json,
                )
                .await?;
            }
        }
    }
    Ok(())
}

struct BenchResult {
    name: &'static str,
    ops: usize,
    elapsed_secs: f64,
    ops_per_sec: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
}

fn summarize(name: &'static str, latencies_ns: &mut [u64], elapsed_secs: f64) -> BenchResult {
    latencies_ns.sort_unstable();
    let n = latencies_ns.len().max(1);
    let pct = |p: f64| -> f64 {
        let idx = (((n - 1) as f64) * p).round() as usize;
        latencies_ns[idx.min(n - 1)] as f64 / 1_000.0
    };
    BenchResult {
        name,
        ops: latencies_ns.len(),
        elapsed_secs,
        ops_per_sec: latencies_ns.len() as f64 / elapsed_secs,
        p50_us: pct(0.50),
        p95_us: pct(0.95),
        p99_us: pct(0.99),
    }
}

fn print_bench_json(
    mode: &str,
    results: &[BenchResult],
    live_keys: usize,
    revision: u64,
    rss_kib: u64,
    hwm_kib: u64,
) {
    println!("{{");
    println!("  \"mode\": \"{mode}\",");
    println!("  \"benchmarks\": [");
    for (idx, r) in results.iter().enumerate() {
        let comma = if idx + 1 < results.len() { "," } else { "" };
        println!(
            "    {{ \"name\": \"{}\", \"ops\": {}, \"ops_per_sec\": {:.2}, \"p50_us\": {:.2}, \"p95_us\": {:.2}, \"p99_us\": {:.2}, \"elapsed_secs\": {:.4} }}{comma}",
            r.name, r.ops, r.ops_per_sec, r.p50_us, r.p95_us, r.p99_us, r.elapsed_secs
        );
    }
    println!("  ],");
    println!("  \"store\": {{ \"live_keys\": {live_keys}, \"revision\": {revision} }},");
    println!(
        "  \"memory\": {{ \"rss_kib\": {rss_kib}, \"rss_mib\": {:.2}, \"hwm_kib\": {hwm_kib}, \"hwm_mib\": {:.2} }}",
        rss_kib as f64 / 1024.0,
        hwm_kib as f64 / 1024.0,
    );
    println!("}}");
}

fn print_bench_table(results: &[BenchResult]) {
    println!();
    println!(
        "{:<36} {:>10} {:>12} {:>10} {:>10} {:>10} {:>9}",
        "Benchmark", "Ops", "Throughput", "p50 (µs)", "p95 (µs)", "p99 (µs)", "Time (s)"
    );
    println!("{}", "-".repeat(103));
    for r in results {
        println!(
            "{:<36} {:>10} {:>10.0}/s {:>10.2} {:>10.2} {:>10.2} {:>9.3}",
            r.name, r.ops, r.ops_per_sec, r.p50_us, r.p95_us, r.p99_us, r.elapsed_secs
        );
    }
}

fn read_proc_rss_kib() -> (Option<u64>, Option<u64>) {
    let Ok(content) = fs::read_to_string("/proc/self/status") else {
        return (None, None);
    };
    let mut rss = None;
    let mut hwm = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        }
    }
    (rss, hwm)
}

async fn run_remote_bench(
    endpoint: &Endpoint,
    ops: usize,
    threads: usize,
    value_size: usize,
    durable_ops: usize,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if !json_output {
        println!(
            "tachyk remote bench | endpoint={endpoint} | ops={ops} | threads={threads} | value_size={value_size}B | durable_ops={durable_ops}"
        );
    }
    let payload = Arc::new(vec![b'x'; value_size]);
    let key_count = 10_000usize;
    let keys: Arc<Vec<Bytes>> = Arc::new(
        (0..key_count)
            .map(|i| Bytes::from(format!("pods/default/workload-{i:06}")))
            .collect(),
    );

    // Preload 10,000 keys over 8 connections so reads and prefix scans run against 10k live keys
    {
        let mut tasks = Vec::with_capacity(threads);
        let per = key_count / threads;
        for tid in 0..threads {
            let start = tid * per;
            let end = if tid + 1 == threads {
                key_count
            } else {
                start + per
            };
            let ep = endpoint.clone();
            let ks = Arc::clone(&keys);
            let pl = Arc::clone(&payload);
            tasks.push(tokio::spawn(async move {
                let mut cli = Client::connect(&ep).await.expect("connect");
                for k in &ks[start..end] {
                    cli.put(k, &pl, false).await.expect("preload put");
                }
            }));
        }
        for t in tasks {
            t.await?;
        }
        // One durable put to ensure preload is flushed
        let mut c = Client::connect(endpoint).await?;
        c.put(&keys[0], &payload, true).await?;
    }

    let mut results = Vec::new();

    // 1. Remote Read 1T
    {
        let mut cli = Client::connect(endpoint).await?;
        let mut lats = Vec::with_capacity(ops);
        let t0 = Instant::now();
        for i in 0..ops {
            let s = Instant::now();
            let got = cli.get(&keys[i % key_count]).await?;
            std::hint::black_box(got);
            lats.push(s.elapsed().as_nanos() as u64);
        }
        results.push(summarize(
            "remote_read (1T)",
            &mut lats,
            t0.elapsed().as_secs_f64(),
        ));
    }

    // 2. Remote Read MT
    {
        let ops_per = (ops / threads).max(1);
        let t0 = Instant::now();
        let mut tasks = Vec::with_capacity(threads);
        for tid in 0..threads {
            let ep = endpoint.clone();
            let ks = Arc::clone(&keys);
            tasks.push(tokio::spawn(async move {
                let mut cli = Client::connect(&ep).await.expect("connect");
                let mut local = Vec::with_capacity(ops_per);
                let off = tid * 997;
                for i in 0..ops_per {
                    let s = Instant::now();
                    let got = cli.get(&ks[(off + i) % ks.len()]).await.expect("get");
                    std::hint::black_box(got);
                    local.push(s.elapsed().as_nanos() as u64);
                }
                local
            }));
        }
        let mut all = Vec::with_capacity(ops_per * threads);
        for t in tasks {
            all.extend(t.await?);
        }
        results.push(summarize(
            "remote_read (MT)",
            &mut all,
            t0.elapsed().as_secs_f64(),
        ));
    }

    // 3. Remote Hot-Path Write (async WAL) 1T
    {
        let mut cli = Client::connect(endpoint).await?;
        let mut lats = Vec::with_capacity(ops);
        let t0 = Instant::now();
        for i in 0..ops {
            let s = Instant::now();
            cli.put(&keys[i % key_count], &payload, false).await?;
            lats.push(s.elapsed().as_nanos() as u64);
        }
        results.push(summarize(
            "remote_hot_write_async (1T)",
            &mut lats,
            t0.elapsed().as_secs_f64(),
        ));
    }

    // 4. Remote Hot-Path Write (async WAL) MT
    {
        let ops_per = (ops / threads).max(1);
        let t0 = Instant::now();
        let mut tasks = Vec::with_capacity(threads);
        for tid in 0..threads {
            let ep = endpoint.clone();
            let ks = Arc::clone(&keys);
            let pl = Arc::clone(&payload);
            tasks.push(tokio::spawn(async move {
                let mut cli = Client::connect(&ep).await.expect("connect");
                let mut local = Vec::with_capacity(ops_per);
                let off = tid * 997;
                for i in 0..ops_per {
                    let s = Instant::now();
                    cli.put(&ks[(off + i) % ks.len()], &pl, false)
                        .await
                        .expect("put");
                    local.push(s.elapsed().as_nanos() as u64);
                }
                local
            }));
        }
        let mut all = Vec::with_capacity(ops_per * threads);
        for t in tasks {
            all.extend(t.await?);
        }
        results.push(summarize(
            "remote_hot_write_async (MT)",
            &mut all,
            t0.elapsed().as_secs_f64(),
        ));
    }

    // 5. Remote Durable Write (FLAG_DURABLE) 1T
    {
        let d1 = (durable_ops / 4).max(200);
        let mut cli = Client::connect(endpoint).await?;
        let mut lats = Vec::with_capacity(d1);
        let t0 = Instant::now();
        for i in 0..d1 {
            let s = Instant::now();
            cli.put(&keys[i % key_count], &payload, true).await?;
            lats.push(s.elapsed().as_nanos() as u64);
        }
        results.push(summarize(
            "remote_durable_write (1T)",
            &mut lats,
            t0.elapsed().as_secs_f64(),
        ));
    }

    // 6. Remote Durable Write (FLAG_DURABLE, group commit) MT
    {
        let ops_per = (durable_ops / threads).max(1);
        let t0 = Instant::now();
        let mut tasks = Vec::with_capacity(threads);
        for tid in 0..threads {
            let ep = endpoint.clone();
            let ks = Arc::clone(&keys);
            let pl = Arc::clone(&payload);
            tasks.push(tokio::spawn(async move {
                let mut cli = Client::connect(&ep).await.expect("connect");
                let mut local = Vec::with_capacity(ops_per);
                let off = tid * 1009;
                for i in 0..ops_per {
                    let s = Instant::now();
                    cli.put(&ks[(off + i) % ks.len()], &pl, true)
                        .await
                        .expect("durable put");
                    local.push(s.elapsed().as_nanos() as u64);
                }
                local
            }));
        }
        let mut all = Vec::with_capacity(ops_per * threads);
        for t in tasks {
            all.extend(t.await?);
        }
        results.push(summarize(
            "remote_durable_write (MT)",
            &mut all,
            t0.elapsed().as_secs_f64(),
        ));
    }

    // 7. Remote Prefix Scan (100 matches / 10k keys)
    {
        let scans = 1_000usize;
        let mut cli = Client::connect(endpoint).await?;
        let mut lats = Vec::with_capacity(scans);
        let t0 = Instant::now();
        for _ in 0..scans {
            let s = Instant::now();
            let list = cli.list_prefix(b"pods/default/workload-0001").await?;
            debug_assert_eq!(list.len(), 100);
            std::hint::black_box(list);
            lats.push(s.elapsed().as_nanos() as u64);
        }
        results.push(summarize(
            "remote_list_prefix (100/10k)",
            &mut lats,
            t0.elapsed().as_secs_f64(),
        ));
    }

    let mut cli = Client::connect(endpoint).await?;
    let st = cli.status().await?;
    let (rss_end, hwm_end) = read_proc_rss_kib();
    if json_output {
        print_bench_json(
            "remote",
            &results,
            st.live_keys as usize,
            st.revision,
            rss_end.unwrap_or(0),
            hwm_end.unwrap_or(0),
        );
    } else {
        print_bench_table(&results);
        println!(
            "\nServer summary: live_keys={} revision={} durable_rev={} wal_bytes={}",
            st.live_keys, st.revision, st.durable_revision, st.wal_bytes
        );
    }
    Ok(())
}

async fn run_local_bench(
    ops: usize,
    threads: usize,
    value_size: usize,
    durable_ops: usize,
    baseline_ops: usize,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::TempDir::new()?;
    let payload = Bytes::from(vec![b'x'; value_size]);
    let (rss_start, _) = read_proc_rss_kib();

    if !json_output {
        println!(
            "tachyk local bench | ops={ops} | threads={threads} | value_size={value_size}B | durable_ops={durable_ops} | baseline_ops={baseline_ops}"
        );
    }

    let baseline_path = tmp.path().join("baseline_sync.log");
    let baseline_res = {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&baseline_path)?;
        let record = vec![b'b'; value_size + 48];
        let mut lats = Vec::with_capacity(baseline_ops);
        let t0 = Instant::now();
        for _ in 0..baseline_ops {
            let s = Instant::now();
            f.write_all(&record)?;
            f.sync_data()?;
            lats.push(s.elapsed().as_nanos() as u64);
        }
        summarize(
            "baseline_sync_fdatasync (1T)",
            &mut lats,
            t0.elapsed().as_secs_f64(),
        )
    };

    let store_dir = tmp.path().join("store");
    let store = Arc::new(Store::open(
        &store_dir,
        StoreConfig {
            keep_history: false,
            ..StoreConfig::default()
        },
    )?);

    let key_count = 10_000usize.min(ops.max(1));
    let keys: Arc<Vec<Bytes>> = Arc::new(
        (0..key_count)
            .map(|i| Bytes::from(format!("pods/default/workload-{i:06}")))
            .collect(),
    );

    let hot_write_1t = {
        let mut lats = Vec::with_capacity(ops);
        let t0 = Instant::now();
        for i in 0..ops {
            let k = keys[i % key_count].clone();
            let s = Instant::now();
            store.put(k, payload.clone())?;
            lats.push(s.elapsed().as_nanos() as u64);
        }
        let elapsed = t0.elapsed().as_secs_f64();
        store.flush()?;
        summarize("hot_write_async_wal (1T)", &mut lats, elapsed)
    };

    let hot_write_mt = {
        let ops_per_t = (ops / threads).max(1);
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let s_ref = Arc::clone(&store);
            let k_ref = Arc::clone(&keys);
            let p_ref = payload.clone();
            handles.push(thread::spawn(move || {
                let mut local = Vec::with_capacity(ops_per_t);
                let offset = tid * 997;
                for i in 0..ops_per_t {
                    let k = k_ref[(offset + i) % k_ref.len()].clone();
                    let st = Instant::now();
                    s_ref.put(k, p_ref.clone()).expect("put");
                    local.push(st.elapsed().as_nanos() as u64);
                }
                local
            }));
        }
        let mut all_lats = Vec::with_capacity(ops_per_t * threads);
        for h in handles {
            all_lats.extend(h.join().expect("worker"));
        }
        let elapsed = t0.elapsed().as_secs_f64();
        store.flush()?;
        summarize("hot_write_async_wal (MT)", &mut all_lats, elapsed)
    };

    let read_1t = {
        let mut lats = Vec::with_capacity(ops);
        let t0 = Instant::now();
        for i in 0..ops {
            let k = &keys[i % key_count];
            let s = Instant::now();
            let got = store.get(k);
            std::hint::black_box(got);
            lats.push(s.elapsed().as_nanos() as u64);
        }
        summarize("in_memory_read (1T)", &mut lats, t0.elapsed().as_secs_f64())
    };

    let read_mt = {
        let ops_per_t = (ops / threads).max(1);
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let s_ref = Arc::clone(&store);
            let k_ref = Arc::clone(&keys);
            handles.push(thread::spawn(move || {
                let mut local = Vec::with_capacity(ops_per_t);
                let offset = tid * 997;
                for i in 0..ops_per_t {
                    let k = &k_ref[(offset + i) % k_ref.len()];
                    let st = Instant::now();
                    let got = s_ref.get(k);
                    std::hint::black_box(got);
                    local.push(st.elapsed().as_nanos() as u64);
                }
                local
            }));
        }
        let mut all_lats = Vec::with_capacity(ops_per_t * threads);
        for h in handles {
            all_lats.extend(h.join().expect("worker"));
        }
        summarize(
            "in_memory_read (MT)",
            &mut all_lats,
            t0.elapsed().as_secs_f64(),
        )
    };

    let durable_mt = {
        let ops_per_t = (durable_ops / threads).max(1);
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let s_ref = Arc::clone(&store);
            let k_ref = Arc::clone(&keys);
            let p_ref = payload.clone();
            handles.push(thread::spawn(move || {
                let mut local = Vec::with_capacity(ops_per_t);
                let offset = tid * 1009;
                for i in 0..ops_per_t {
                    let k = k_ref[(offset + i) % k_ref.len()].clone();
                    let st = Instant::now();
                    let receipt = s_ref.put(k, p_ref.clone()).expect("put");
                    s_ref
                        .wait_durable_blocking(receipt.revision)
                        .expect("wait_durable");
                    local.push(st.elapsed().as_nanos() as u64);
                }
                local
            }));
        }
        let mut all_lats = Vec::with_capacity(ops_per_t * threads);
        for h in handles {
            all_lats.extend(h.join().expect("worker"));
        }
        summarize(
            "durable_group_commit_write (MT)",
            &mut all_lats,
            t0.elapsed().as_secs_f64(),
        )
    };

    let prefix_scan = {
        let scans = 1_000usize;
        let mut lats = Vec::with_capacity(scans);
        let t0 = Instant::now();
        for _ in 0..scans {
            let s = Instant::now();
            let list = store.list_prefix(b"pods/default/workload-0001");
            std::hint::black_box(list);
            lats.push(s.elapsed().as_nanos() as u64);
        }
        summarize(
            "list_prefix (100 matches / 10k)",
            &mut lats,
            t0.elapsed().as_secs_f64(),
        )
    };

    let watch_fanout = {
        let watch_ops = ops.clamp(100, 1_000);
        let mut ws = store.watch(Bytes::from_static(b"bench-watch/"));
        let mut lats = Vec::with_capacity(watch_ops);
        let t0 = Instant::now();
        for i in 0..watch_ops {
            let k = Bytes::from(format!("bench-watch/ev-{i:06}"));
            let s = Instant::now();
            store.put(k, payload.clone())?;
            let _ = ws.recv().await;
            lats.push(s.elapsed().as_nanos() as u64);
        }
        summarize(
            "watch_fanout (1 subscriber)",
            &mut lats,
            t0.elapsed().as_secs_f64(),
        )
    };

    let pod_scheduling = {
        let sched_pods = ops.clamp(100, 1_000);
        let sched_dir =
            std::env::temp_dir().join(format!("tachyk-bench-sched-{}", std::process::id()));
        let _ = fs::remove_dir_all(&sched_dir);
        let sched_store = Arc::new(Store::open(&sched_dir, StoreConfig::default())?);
        for i in 0..10 {
            let node = tachyk_scheduler::Node {
                name: format!("bench-node-{i}"),
                cpu_capacity_millis: 64_000,
                mem_capacity_mib: 131_072,
                cpu_allocatable_millis: 64_000,
                mem_allocatable_mib: 131_072,
                labels: Default::default(),
                taints: Vec::new(),
                ready: true,
                extended_allocatable: Default::default(),
            };
            sched_store.put(tachyk_scheduler::node_key(&node.name), node.encode())?;
        }
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let sched = Scheduler::new(Arc::clone(&sched_store), SchedulerConfig::default());
        let sched_task = tokio::spawn(async move {
            sched
                .run(async {
                    let _ = stop_rx.await;
                })
                .await;
        });
        let mut sched_watch = sched_store.watch(Bytes::from_static(tachyk_scheduler::PODS_PREFIX));
        let mut lats = Vec::with_capacity(sched_pods);
        let t0 = Instant::now();
        for i in 0..sched_pods {
            let pod = tachyk_scheduler::Pod {
                namespace: "bench".to_string(),
                name: format!("sched-pod-{i:05}"),
                owner_deployment: None,
                cpu_millis: 100,
                mem_mib: 64,
                priority: 0,
                node_selector: Default::default(),
                tolerations: Vec::new(),
                phase: tachyk_scheduler::PodPhase::Pending,
                node_name: None,
                created_at_ns: tachyk_scheduler::now_ns(),
                scheduled_at_ns: 0,
                runtime_spec: Default::default(),
                runtime_status: Default::default(),
                pod_ip: None,
                pod_port: None,
                labels: Default::default(),
                extended_resources: Default::default(),
                node_affinity: None,
                pod_affinity: None,
                pod_anti_affinity: None,
                topology_spread_constraints: Vec::new(),
            };
            let s_time = Instant::now();
            sched_store.put(
                tachyk_scheduler::pod_key(&pod.namespace, &pod.name),
                pod.encode(),
            )?;
            loop {
                if let Ok(ev) = sched_watch.recv().await
                    && ev.kind == WatchEventKind::Put
                    && let Some(val) = ev.value.as_ref()
                    && let Ok(p) = tachyk_scheduler::Pod::decode(val)
                    && p.phase == tachyk_scheduler::PodPhase::Scheduled
                {
                    break;
                }
            }
            lats.push(s_time.elapsed().as_nanos() as u64);
        }
        let _ = stop_tx.send(());
        let _ = sched_task.await;
        let _ = fs::remove_dir_all(&sched_dir);
        summarize(
            "pod_scheduling (10 nodes)",
            &mut lats,
            t0.elapsed().as_secs_f64(),
        )
    };

    let (rss_end, hwm_end) = read_proc_rss_kib();
    let st = store.status();
    let results = [
        baseline_res,
        read_1t,
        read_mt,
        hot_write_1t,
        hot_write_mt,
        durable_mt,
        prefix_scan,
        watch_fanout,
        pod_scheduling,
    ];

    if json_output {
        print_bench_json(
            "local",
            &results,
            st.live_keys,
            st.revision,
            rss_end.unwrap_or(0),
            hwm_end.unwrap_or(0),
        );
    } else {
        print_bench_table(&results);
        println!(
            "\nStore summary: live_keys={} revision={} durable_rev={} wal_bytes={}",
            st.live_keys, st.revision, st.durable_revision, st.wal_bytes
        );
        println!(
            "Memory (Linux /proc/self/status): VmRSS_start={} KiB | VmRSS_end={} KiB ({:.2} MiB) | VmHWM={} KiB ({:.2} MiB)",
            rss_start.unwrap_or(0),
            rss_end.unwrap_or(0),
            rss_end.unwrap_or(0) as f64 / 1024.0,
            hwm_end.unwrap_or(0),
            hwm_end.unwrap_or(0) as f64 / 1024.0,
        );
    }
    Ok(())
}

#[derive(Subcommand, Debug)]
enum ImageCmd {
    /// Pull an OCI image from a v2 registry and unpack its rootfs into the local cache.
    Pull {
        /// OCI image reference (e.g. alpine:3.20 or ghcr.io/org/app:v1).
        reference: String,
        /// Optional cache directory (defaults to <data-dir>/oci-cache).
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Container image rootfs storage driver: auto | composefs | overlayfs.
        #[arg(long, env = "TACHYK_IMAGE_STORE", default_value = "auto")]
        image_store: String,
        /// Optional OCI registry mirror URL (e.g. http://10.0.0.1:5000) tried before upstream registries.
        #[arg(long, env = "TACHYK_REGISTRY_MIRROR")]
        registry_mirror: Option<String>,
    },
    /// Export one or more OCI images into a standard OCI Image Layout tar bundle for air-gapped clusters.
    Export {
        /// One or more OCI image references (e.g. alpine:3.20 ghcr.io/org/app:v1).
        #[arg(required = true)]
        references: Vec<String>,
        /// Output tar bundle path.
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        /// Optional registry cache directory (defaults to <data-dir>/registry-cache).
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Optional OCI registry mirror URL to pull from before upstream registries.
        #[arg(long, env = "TACHYK_REGISTRY_MIRROR")]
        registry_mirror: Option<String>,
    },
    /// Import an OCI Image Layout tar bundle into the local registry cache with SHA-256 verification.
    Import {
        /// Path to the OCI Image Layout tar bundle created by `tachyk image export`.
        bundle: PathBuf,
        /// Optional registry cache directory (defaults to <data-dir>/registry-cache).
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum RegistryCmd {
    /// Start the built-in OCI Distribution v2 pull-through cache / mirror HTTP server.
    Serve {
        /// TCP listen address for the OCI Distribution v2 HTTP server.
        #[arg(long, env = "TACHYK_REGISTRY_BIND", default_value = "127.0.0.1:5000")]
        bind: std::net::SocketAddr,
        /// Directory storing content-addressed SHA-256 blobs and manifest metadata (defaults to <data-dir>/registry-cache).
        #[arg(long, env = "TACHYK_REGISTRY_CACHE_DIR")]
        cache_dir: Option<PathBuf>,
        /// Maximum disk cache size in bytes before LRU eviction (0 disables eviction).
        #[arg(
            long,
            env = "TACHYK_REGISTRY_MAX_CACHE_BYTES",
            default_value_t = tachyk_agent::registry_mirror::DEFAULT_MAX_CACHE_BYTES
        )]
        max_cache_bytes: u64,
        /// Registry mirror rewrite rule in <host>=<upstream> form (repeatable, e.g. docker.io=https://registry-1.docker.io).
        #[arg(
            long = "mirror",
            alias = "registry-mirror",
            value_name = "HOST=UPSTREAM"
        )]
        mirrors: Vec<String>,
        /// Air-gap offline mode: serve strictly from local cache with zero outbound network calls.
        #[arg(long, alias = "registry-offline", env = "TACHYK_REGISTRY_OFFLINE")]
        offline: bool,
    },
}

fn build_gpu_config_from_cli(
    enabled: bool,
    cdi_dirs: Vec<PathBuf>,
    time_slicing_replicas: u32,
) -> tachyk_agent::gpu::GpuConfig {
    let mut cfg = tachyk_agent::gpu::GpuConfig {
        enabled,
        time_slicing_replicas: time_slicing_replicas.max(1),
        ..Default::default()
    };
    if !cdi_dirs.is_empty() {
        cfg.cdi_dirs = cdi_dirs;
    }
    cfg
}

/// Returns the data directory only when `--data-dir` or `TACHYK_DATA_DIR` was set explicitly.
fn explicit_data_dir(data_dir: &std::path::Path) -> Option<PathBuf> {
    let explicit = std::env::args_os().any(|a| {
        let s = a.to_string_lossy();
        s == "--data-dir" || s.starts_with("--data-dir=")
    }) || std::env::var_os("TACHYK_DATA_DIR").is_some_and(|v| !v.is_empty());
    explicit.then(|| data_dir.to_path_buf())
}

/// Parses a comma-separated TCP port list for the host firewall; "off" or empty disables it.
fn parse_host_firewall_ports(value: &str) -> Result<Vec<u16>, String> {
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("off") || value.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|p| {
            p.trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("invalid host firewall port {:?}", p.trim()))
        })
        .collect()
}

/// Parses a host firewall port range "START-END"; "off" or empty disables the range.
fn parse_host_firewall_range(value: &str) -> Result<Option<(u16, u16)>, String> {
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("off") || value.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let (start, end) = value.split_once('-').ok_or_else(|| {
        format!("invalid host firewall port range {value:?} (expected START-END or off)")
    })?;
    let start = start
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("invalid host firewall port range start in {value:?}"))?;
    let end = end
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("invalid host firewall port range end in {value:?}"))?;
    if start == 0 || end == 0 || start > end {
        return Err(format!("invalid host firewall port range {value:?}"));
    }
    Ok(Some((start, end)))
}
