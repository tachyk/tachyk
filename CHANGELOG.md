# Changelog

All notable changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/).

## [Unreleased]

### Added
- **Encrypted Scheduled S3 Disaster Recovery (`tachyk-store::backup`, `tachyk backup`, `tachyk restore`)**:
  - Added a pure-Rust S3-compatible AWS Signature Version 4 (SigV4) client supporting AWS S3, Cloudflare R2, Hetzner Object Storage, Scaleway Object Storage, and MinIO (`PUT`, `GET`, `ListObjectsV2`, `DELETE`, path-style and virtual-hosted-style addressing) with credentials loaded from environment variables or `--s3-credentials-file` and zeroized in memory.
  - Added client-side AEAD backup encryption (`AES-256-GCM` and `ChaCha20-Poly1305`, `TKBK0001` authenticated header container) with per-file SHA-256 `manifest.json` integrity verification and atomic staging restore.
  - Added `tachyk backup create|list|prune|keygen`, `tachyk restore` (with non-empty `--data-dir` protection unless `--force`), built-in scheduled S3 backup loop on `tachyk serve` (`--s3-backup-endpoint`, `--s3-backup-bucket`, `--s3-backup-region`, `--s3-backup-prefix`, `--s3-backup-interval`, `--s3-backup-retention`, `--s3-backup-encryption-key-file`, `--s3-credentials-file`), Prometheus metrics (`tachyk_backup_runs_total`, `tachyk_backup_last_success_timestamp_seconds`, `tachyk_backup_last_size_bytes`), and [Encrypted S3 Backup and Disaster Recovery](docs/backup-restore.md).
- **Built-in OCI image registry mirror / pull-through cache and air-gapped image bundles (`tachyk-agent::registry_mirror`)**:
  - Implemented a pure-Rust OCI Distribution Spec v2 HTTP pull-through cache server (`GET/HEAD /v2/`, `/v2/<name>/manifests/<reference>`, `/v2/<name>/blobs/<digest>`, `/v2/_catalog`) with content-addressed SHA-256 disk storage, strict upstream digest verification, single-flight deduplication for concurrent pulls, configurable disk quota with LRU eviction, `<host>=<upstream>` mirror rewrite rules, `WWW-Authenticate: Bearer` token exchange, and air-gapped `--offline` mode.
  - Added `tachyk registry serve` (`--bind`, `--cache-dir`, `--max-cache-bytes`, `--mirror`, `--offline`), `tachyk image export <ref>... -o <bundle.tar>`, `tachyk image import <bundle.tar>` (standard OCI Image Layout v1.0.0 tar bundles with strict SHA-256 verification on import), and `--registry-mirror <url>` (`TACHYK_REGISTRY_MIRROR`) on `tachyk agent`, `tachyk join`, and `tachyk image pull`.
  - Exported Prometheus metrics (`tachyk_registry_mirror_hits_total`, `tachyk_registry_mirror_misses_total`, `tachyk_registry_mirror_bytes_served_total`, `tachyk_registry_mirror_cache_bytes`) and added [OCI Registry Mirror and Air-Gap Image Bundles](docs/registry-mirror.md).
- **Zero-downtime rolling upgrades (`tachyk upgrade`)**:
  - Added `RaftNode::step_down()` in `tachyk-raft` for graceful leadership transfer prior to leader node restarts.
  - Added `tachyk upgrade plan`, `tachyk upgrade apply`, `tachyk upgrade status`, and `tachyk upgrade rollback` subcommands with deterministic upgrade ordering (control-plane followers first, leader step-down and upgrade next, worker cordon/drain/upgrade/uncordon last), SHA-256 artifact verification, atomic staged binary backup and swap, API/quorum readiness probing, and automatic rollback on health or quorum failure.
  - Added 3-node HA rolling upgrade, automatic rollback, and CLI end-to-end integration tests in `crates/tachyk-cli/tests/rolling_upgrade.rs`.
- **Verified GitOps (Argo CD, Flux, and Helm) compatibility**:
  - Added end-to-end Argo CD (`Application`/`AppProject`) and Flux (`Kustomization`/`HelmRelease` + Helm v3 `sh.helm.release.v1.*` Secrets) reconciliation integration tests in `crates/tachyk-compat/tests/gitops_compat.rs`.
  - Fixed Kubernetes API shim `PATCH` handling so main-resource `PATCH` (including Server-Side Apply) preserves controller-managed `.status` and immutable metadata (`uid`, `creationTimestamp`, `deletionTimestamp`) when `subresources.status` is enabled, added `dryRun=All` support on `/status` `PUT`/`PATCH`, and fixed swapped `api_version`/`field_manager` arguments on `approval` subresource Server-Side Apply.
- `tachyk migrate node` and `tachyk migrate cluster` for live workload and cluster state migration: node-to-node cordon/drain/reschedule with pre-flight capacity and constraint validation, readiness verification, and automatic rollback on failure; cluster-to-cluster namespace, prefix, or full state transfer with `--dry-run`, SHA-256 + CRC32 readback verification, JSON audit bundle export, and `--atomic-cutover` with destination rollback on error.
- `tachyk replay` (`tachyk-wal::replay`) for strict read-only, sandboxed replay of WAL history and incident timelines from live data directories (including KMS-encrypted segments) or PITR backup archives, supporting `--from-rev`, `--to-rev`, `--from-time`, `--to-time`, `--filter-prefix`, `--format table|json`, and verified binary snapshot export (`--export-snapshot`).
- Optional node-to-node WireGuard auto-mesh (`--wg-auto-mesh`, off by default) across `tachyk serve`, `tachyk join`, and `tachyk agent`: local RFC 7748 X25519 keypair generation stored with `0600` permissions (private key never leaves the node), store-backed control-plane peer registry and RBAC-protected discovery/endpoint-rotation HTTP API (`/tachyk/v1/wg-mesh/peers`), live multi-node peer convergence over both native binary and HTTP APIs, optional control-plane UDP NAT relay fallback (`--wg-relay`, `--wg-relay-addr`), and Prometheus metrics on `/metrics`.
- **Kubernetes Secrets Encryption at Rest (`tachyk-security::encryption`, `tachyk-store`, `tachyk-cli`)**:
  - Added pure-Rust per-secret envelope encryption (`AES-256-GCM` and `ChaCha20-Poly1305`) with random 256-bit DEKs, 96-bit nonces, resource-bound AAD (preventing cross-namespace ciphertext transplant), versioned `tachyk:enc:v1:...` envelopes, and memory zeroization on drop.
  - Added pluggable `KmsProvider` backends: `LocalKekProvider` (supporting standalone `0600` key files and Kubernetes `apiserver.config.k8s.io/v1` `EncryptionConfiguration` YAML/JSON with ordered multi-key fallback and `identity` migration mode) and `KmsV2UnixSocketProvider` (Unix domain socket KMS v2 client with health checks and bounded zeroizing DEK cache).
  - Integrated transparent encrypt-on-write / decrypt-on-read directly into `tachyk-store::Store` so WAL frames and snapshots store zero plaintext bytes for `Secret` objects while Kubernetes API reads and watches work seamlessly.
  - Added `--encryption-provider-config` (`TACHYK_ENCRYPTION_PROVIDER_CONFIG`) and `--secrets-encryption-key-file` (`TACHYK_SECRETS_ENCRYPTION_KEY_FILE`) to `tachyk serve`, plus `tachyk secrets keygen`, `tachyk secrets status`, and zero-downtime `tachyk secrets rotate` (with WAL compaction), documented in [Secrets Encryption at Rest](docs/secrets-encryption.md).
- **`composefs` / `EROFS` content-addressed image store with `fs-verity` (`tachyk-agent::composefs`)**:
  - Added a shared SHA-256 content-addressed backing object store (`<cache_dir>/composefs/objects/<aa>/<rest>`) with atomic cross-image deduplication, Linux `fs-verity` kernel probing/enablement (`FS_IOC_ENABLE_VERITY` / `FS_IOC_MEASURE_VERITY`), and deterministic userspace Merkle-tree SHA-256 fallback.
  - Implemented a pure-Rust EROFS v1 metadata image builder and validator embedding `trusted.overlay.metacopy`, `trusted.overlay.redirect`, and `trusted.overlay.verity` xattrs, plus a per-pod `composefs` mount driver with automatic startup probing and seamless fallback to `overlayfs` (`metacopy=on`).
  - Added `--image-store <auto|composefs|overlayfs>` (`TACHYK_IMAGE_STORE`, default `auto`) to `tachyk agent`, `tachyk join`, and `tachyk image pull`, exposed `tachyk_image_store_*` and `tachyk_kernel_feature_enabled{feature="erofs"|"fsverity"|"composefs"}` Prometheus metrics, and documented the store in `docs/kernel-tuning.md`.
- **Built-in Gateway API L7 reverse proxy and automatic ACME / Let's Encrypt TLS** (`tachyk-net`, `tachyk-compat`, `tachyk-cli`):
  - Registered `TLSRoute` (`tlsroutes`) and `GRPCRoute` (`grpcroutes`) alongside `GatewayClass`, `Gateway`, and `HTTPRoute` under `gateway.networking.k8s.io/v1` with live `tachyk-store` loading and `Accepted`/`Programmed` status reconciliation.
  - Expanded `GatewayRouter` with bounded ReDoS-safe `RegularExpression` path/header/query matching, query parameter matching, GCD-interleaved weighted backend splitting, `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestRedirect` (HTTP-to-HTTPS), `URLRewrite`, per-route timeouts, and `TLSRoute`/`GRPCRoute` resolution.
  - Added pure-Rust async HTTP/1.1 + HTTP/2 + TLS (SNI) + WebSocket L7 reverse proxy (`tachyk_net::gateway_proxy`) and RFC 8555 ACME v2 client (`tachyk_net::acme`) supporting `HTTP-01`, `TLS-ALPN-01`, pluggable `DNS-01`, AES-256-GCM encrypted cluster-replicated certificate storage with distributed HA renewal leases, zero-downtime `SniCertResolver` hot-reload, CLI flags on `tachyk serve` (`--gateway-bind`, `--gateway-https-bind`, `--acme-email`, `--acme-directory`, `--acme-staging`, `--acme-domains`), Prometheus metrics (`tachyk_gateway_requests_total`, `tachyk_gateway_request_duration_seconds`, `tachyk_acme_cert_expiry_seconds`), live mock-ACME E2E tests, and documentation in `docs/gateway-api-acme.md`.
- Grafana dashboards in `dashboards/` built only on metrics exported by `tachyk`: control plane and API latency, Raft and io_uring WAL, node cgroup v2 and PSI, networking, DNS, eBPF, and CNI, and the node autoscaler.
- `cargo xtask dashboards-check` validates the dashboard JSON files and fails when a query references a `tachyk_*` metric that is not declared in `crates/`. It also runs as part of `cargo xtask check`.
- Issue forms (`.github/ISSUE_TEMPLATE/bug_report.yml`, `feature_request.yml`, `config.yml`) and a pull request template (`.github/PULL_REQUEST_TEMPLATE.md`).
- Reusable deploy workflow `.github/workflows/reusable-deploy-tachyk.yml` for projects that deploy `tachyk`, with caller workflows in `templates/ci/`. It verifies the release signature and checksum, starts `tachyk serve`, and smoke-tests `/healthz`, `/readyz`, and `/metrics`.
- CoreDNS / Kubernetes DNS 1.1.0 specification parity for the built-in pure-Rust in-memory DNS server (`tachyk-net`): EDNS0 (`OPT` negotiation and `BADVERS`), clean UDP `TC=1` RR-boundary truncation with full TCP fallback, `dns-version.cluster.local` `TXT` (`"1.1.0"`), authoritative `SOA`/`NS` and RFC 2308 negative authority sections, dual-stack `A`/`AAAA` and `ip6.arpa` `PTR` support for Services, Headless Services, `EndpointSlice`s, and Pods, hot-reloaded `kube-system/tachyk-dns` and `kube-system/coredns` ConfigMaps (`stubDomains`, `upstreamNameservers`, `hosts`, and CoreDNS `Corefile`), multi-upstream failover across all `/etc/resolv.conf` resolvers, a 16-shard bounded LRU+TTL positive/negative cache, Prometheus `tachyk_dns_*_total` metrics, `tachyk net --dns-upstream` and `--dns-cache-size` CLI flags, and the `dns_conformance` integration test suite.
- **Pure-Rust Netlink Cutover (Roadmap 2.1b):** Added `NetlinkExecutor` (`NETLINK_ROUTE` VXLAN/FDB/ARP/route + `NETLINK_GENERIC` WireGuard peer mutations) in `tachyk-net::overlay` (wired into `tachyk-agent`) and atomic `NETLINK_NETFILTER` `nf_tables` DNAT batch commits (`render_nftables_batch` + `NftNetlinkClient`) in `tachyk-net::service_proxy`, keeping command execution as a probed fallback with Prometheus counters.
- **eBPF Service Load Balancing (Roadmap 2.2):** Added `tachyk-net::ebpf_lb` (`cgroup/connect4`, `cgroup/connect6`, and `sockops` pure-Rust eBPF bytecode + `tachyk net --ebpf-lb`) for ClusterIP and NodePort services with automatic fallback to netlink `nf_tables` and Prometheus metrics (`tachyk_ebpf_lb_*`).
- **eBPF NetworkPolicy Enforcement (Roadmap 2.3):** Added `tachyk-net::ebpf_policy` (TCX/TC/`cgroup_skb` eBPF programs driven by `NetworkPolicyEngine` verdicts + `tachyk net --ebpf-policy`), automatic fallback, Prometheus metrics (`tachyk_ebpf_policy_*`), and the Kubernetes NetworkPolicy conformance suite (`crates/tachyk-net/tests/network_policy_conformance.rs`).
- Defensive security CI suite (`.github/workflows/defensive-security.yml`) that runs on every pull request and push to `main` touching product files, plus a daily schedule: `cargo-audit` and `cargo-deny` (advisories, licenses, bans, sources) with a new `deny.toml`, a bounded `cargo-fuzz` smoke run, Schemathesis contract fuzzing against a live `tachyk serve` with RBAC, hardening regression tests for RBAC, NetworkPolicy, Seccomp-BPF, Landlock, and mTLS, and Kubescape (NSA, MITRE) and kube-bench posture scans.
- `cargo xtask api-auth-check` verifies that every operation in the served OpenAPI document rejects requests with missing or invalid credentials and accepts the configured admin token.
- `cargo xtask scan-report <kubescape|kube-bench> <report.json>` gates scanner JSON reports and fails closed on missing, malformed, or empty reports and on failed high or critical Kubescape controls.

### Documentation
- Added [Zero-Downtime Rolling Upgrades](docs/upgrades.md) and [GitOps Compatibility (Argo CD, Flux, and Helm)](docs/gitops.md), and updated `README.md`, `ROADMAP.md`, and `docs/terraform-feature-manifest.json`.
- Added [Observability](docs/observability.md) with the Prometheus metric reference, dashboard import instructions, and CI/CD template usage. The roadmap marks Grafana dashboards and CI/CD templates as shipped.
- Roadmap: added the networking and node connectivity track with the planned optional node-to-node WireGuard auto-mesh (automatic key exchange on `tachyk join`, control-plane peer discovery and endpoint updates, optional control-plane relay fallback for nodes behind NAT).

### Changed
- CodeQL now runs on every pull request targeting `main`, including pull requests that only change Markdown files or files under `docs/`. The `paths-ignore` filter on the `pull_request` trigger was removed so that every merged change has a CodeQL result, which the OpenSSF Scorecard SAST check measures. Pushes to `main` and the weekly scan are unchanged.
- `cargo xtask hygiene` no longer flags the `Co-authored-by: dependabot[bot]` trailer that GitHub adds to Dependabot commits. Five squash-merged Dependabot commits on `main` carry that trailer, which made the hygiene scan fail on `main` and on every pull request. Other bot co-author trailers are still flagged.
- Kubernetes API shim watch performance: larger HTTP/2 flow-control windows
  (1 MiB stream, 4 MiB connection, adaptive window), a byte-level fast path
  that updates `metadata.resourceVersion` on watch events without a full JSON
  parse, a single parse of the stored object on PATCH, coalescing of queued
  watch frames into chunks of up to 16 KiB, and a fixed-size sliding bitset
  instead of a per-watcher `HashSet` for revision deduplication.
- Watch streams keep out-of-order revisions produced by concurrent store
  shards: each stream tracks the revisions it has already delivered, and
  buffered history replay is sorted by revision.
- Updated `rcgen` from 0.13 to 0.14 and ported the certificate issuance code in `tachyk-security` to the new `Issuer` API. Generated keys stay ECDSA P-256 (`KeyPair::generate_for`), because `KeyPair::generate` now defaults to P-384.
- Dependency updates: `sha2` 0.11, `thiserror` 2.0.24, `sigstore/cosign-installer` v4.1.4 (Cosign v3.1.5), `actions/attest-build-provenance` v4.2.2, and `anchore/sbom-action` v0.24.4.
- Updated `parking_lot` from 0.12.5 to 0.13.0. The ClusterFuzzLite builder now installs nightly-2026-12-25 (Rust 1.103), because `parking_lot` 0.13 requires Rust 1.95 or newer and the pinned base builder ships Rust 1.91.

### Removed
- The proprietary enterprise crate (offline license verification, tamper-evident
  audit chain, multi-cluster federation registry, and embedded dashboard) is no
  longer part of this repository. The `tachyk license verify` /
  `tachyk license status` subcommands, their `--pubkey-b64` public key
  override, and `tachyk serve --dashboard` were removed from the CLI.
  Enterprise modules are distributed separately; the Apache-2.0 core, including
  the JSONL security audit log (`--audit-log`), is unchanged.

### Fixed
- `tachyk-api::kernel_tune`: Included `FS_IOCTL_DEV` in Landlock ABI v5+ `rw_file_access` so `ioctl` on allowed device nodes such as `/dev/null` is not rejected on Linux 6.12+ kernels.
- `tachyk-net::dns`: `DnsServer::bind_with_upstream` now retries ephemeral port (`:0`) UDP+TCP binding up to 16 times when the companion TCP port is occupied in Linux/BSD's independent TCP ephemeral port pool, eliminating intermittent `has_tcp()` failures in parallel runs.
- `tachyk-raft`: Prevented an active Leader from granting `PreVoteReq` to stale/joining peers (`leader_alive` now checks `g.role == Role::Leader`), short-circuited `run_election` immediately upon reaching quorum, and scaled election/replication RPC timeouts with `election_timeout_max_ms` (minimum 500 ms) so parallel WAL `fsync` contention does not cause spurious election or quorum timeouts.

### Added
- **Bring-Your-Own-CNI (`--cni=external`) and CNI 1.0.0 conformance suite**:
  - Added `--cni <builtin|external>` (default `builtin`), `--cni-conf-dir` (default `/etc/cni/net.d`), and `--cni-bin-dir` (default `/opt/cni/bin`) flags and `TACHYK_CNI_*` environment variables to `tachyk agent`, `tachyk join`, and `tachyk serve`.
  - Implemented `ExternalCniRunner` in `tachyk-net` (`cni.rs`) with lexicographical `.conflist`/`.conf`/`.json` discovery, forward-chained `ADD`/`CHECK` with `prevResult` threading, capability-filtered `runtimeConfig` (`portMappings`, `bandwidth`, `ips`), reverse-order `DEL`, automatic reverse-order `DEL` rollback on mid-chain `ADD` failure, structured CNI error parsing, `VERSION`, and dual-stack IPv4/IPv6 result support.
  - Wired `--cni=external` in `tachyk-agent` so built-in `IpamAllocator` and VXLAN/WireGuard overlay reconciliation are cleanly disabled when external CNI plugins (Cilium, Calico/BGP, Flannel, Multus) manage pod networking, exposed `tachyk_cni_operations_total{mode,command,result}` on `/metrics`, added a pure-Rust CNI 1.0.0 conformance and built-in parity suite (`crates/tachyk-net/tests/cni_conformance.rs`), and updated `docs/networking.md` with a Built-in `tachyk-net` vs. Bring-Your-Own-CNI capability matrix.
- **Automated Terraform/OpenTofu CLI feature manifest & CI sync (`xtask`, `.github/workflows/terraform-module-sync.yml`)**: Added pure-Rust `cargo xtask terraform-manifest` (`--check` / `--out`) to extract CLI subcommands and flags from `crates/tachyk-cli/src/main.rs` into `docs/terraform-feature-manifest.json`, wired drift verification into `cargo xtask check`, and added `.github/workflows/terraform-module-sync.yml` to dispatch `tachyk-feature-sync` events to `tachyk/terraform-null-tachyk` on merges to `main` (documented in `docs/terraform-sync.md`).
- **Per-Workload Landlock LSM Filesystem Confinement (`tachyk-api`, `tachyk-agent`, `tachyk-cli`):** Added `LandlockPolicy::for_workload`, RAII `PreparedLandlockRuleset` / `prepare_landlock_ruleset`, and async-signal-safe `enforce_prepared_landlock_ruleset` wired into `tachyk-agent` workload spawn (`tachyk agent --landlock`) with a private per-pod `TMPDIR` (`workdir/tmp`) and `tachyk_landlock_enforcements_total{result="enforced"|"fallback"}` Prometheus counters. Measured overhead on Linux 6.12 (ABI v6, `--release`): **+7.9 µs** median spawn latency.
- **Process Hardening (`PR_SET_DUMPABLE(0)` & `PR_CAPBSET_DROP`):** Added `tachyk serve --no-dumpable` (`apply_process_non_dumpable`) and async-signal-safe `apply_workload_process_hardening_pre_exec` wired into hardened workload spawns (Landlock + Seccomp-BPF + non-dumpable + bounding-cap drops: **+16.1 µs** median spawn latency on Linux 6.12).
- **Pure-Rust Cluster Node Autoscaler** (`crates/tachyk-compat/src/autoscaler.rs`, `tachyk autoscaler run|cloud-init|status`): declarative `NodePoolConfig` (JSON/YAML), blank-OS `#cloud-config` bootstrap generator (architecture detection, release download, optional SHA-256 verification, `0600` `/etc/tachyk/join.env`, and `systemd` `tachyk join` unit with POSIX/systemd escaping), extensible `CloudNodeProvider` trait with `HetznerCloudProvider` (REST API v1) and `MockCloudProvider`, unschedulable `Pending` pod bin-packing with in-flight deduplication, cooldown-based cordon/drain/delete scale-down, Prometheus metrics (`tachyk_autoscaler_*`), `--seccomp`/`--label` flags on `tachyk join`, and documentation in `docs/autoscaling.md`.
- **Workload runtime cgroup v2 & Seccomp-BPF wiring (`tachyk-agent`)**:
  - Wired `CgroupV2Manager` into `tachyk-agent`'s workload spawn and teardown path (`spawn_pod_process_with_isolation` / `cleanup_pod_cgroup`), translating pod CPU/memory limits via `CgroupLimits::from_k8s_resources`, attaching spawned PIDs to `cgroup.procs`, removing empty pod cgroup directories on exit, and degrading cleanly on unprivileged hosts with `tachyk_cgroup_enforcements_total{result="enforced"|"fallback"}`.
  - Added `tachyk agent --seccomp` (`AgentConfig::enable_seccomp`) and async-signal-safe `tachyk_api::install_precompiled_seccomp_bpf` to apply `SeccompProfile::for_workload()` in `pre_exec` for direct process workloads (`Sandbox`), recording `tachyk_seccomp_enforced{component="agent"}` and verified with live Linux integration tests checking `/proc/self/status` (`Seccomp: 2`, `NoNewPrivs: 1`) and `EPERM` on `SYS_unshare`.
- **Linux kernel Phase 3 hardening, cgroup v2 enforcement, and socket tuning**:
  - Pure-Rust Linux Seccomp-BPF syscall filter profiles (`tachyk-api::seccomp`, `SeccompProfile::for_serve()`, `SeccompProfile::for_workload()`, `apply_seccomp_profile`) wired to opt-in `tachyk serve --seccomp` with `AUDIT_ARCH` validation, `PR_SET_NO_NEW_PRIVS`, `tachyk_seccomp_enforced` Prometheus gauge, and a live forked-process Linux test proving blocked syscalls return `EPERM` while allowed syscalls succeed (measured overhead on Linux 6.12 `--release`: **+10.7 ns/syscall**, 79.0 ns -> 89.7 ns across 200,000 `SYS_getpid` calls).
  - Pure-Rust cgroup v2 resource enforcement and live reader (`tachyk-agent::cgroup::CgroupV2Manager`, `CgroupLimits::from_k8s_resources`) writing `memory.high` (85% of `memory.max`), `memory.max`, `cpu.max`, `pids.max`, and `cgroup.procs`, with unprivileged fallback and `tachyk_cgroup_enforcements_total{result="enforced"|"fallback"}` Prometheus counters.
  - Added Linux `TCP_FASTOPEN` (`probe_tcp_fastopen_available`, `TcpListenerTuneOptions::tcp_fastopen_qlen`), configurable `SO_SNDBUF`/`SO_RCVBUF`, and `bind_multi_reuseport_listeners` in `tachyk-api::kernel_tune` with loopback integration tests and release-mode accept-burst benchmark (1,600 connections × 16 workers, 5-round median on Linux 6.12: single tuned listener **63.84 ms / 25,064 conn/s**, 4× `SO_REUSEPORT` + `TCP_FASTOPEN` **71.53 ms / 22,368 conn/s**).
  - Added `AuditLogger::flush()` barrier in `tachyk-security::audit` to deterministically drain queued JSONL audit records and eliminate the race in `rbac_enforcement_matrix_and_audit_log`.
  - Documented FIPS 140-3 build profiles (`--features fips`, `--features fips-module`) and automatic mTLS certificate rotation (`CertRotator`) in `README.md` and `docs/security-and-compat.md`, and updated `docs/kernel-tuning.md` and `ROADMAP.md`.
- **Linux kernel Phase 2 hardening, netlink, idmapped mounts, and PSI scheduling**:
  - Active Linux Landlock LSM self-sandboxing (`LandlockPolicy`, `apply_landlock_sandbox`, `PR_SET_NO_NEW_PRIVS`) via `tachyk serve --landlock`, restricting filesystem access to the data/WAL directory, TLS certificates, and audit log parent with `tachyk_landlock_enforced` telemetry and graceful fallback on non-Linux or Landlock-disabled hosts.
  - Added Linux `TCP_DEFER_ACCEPT`, `SO_BUSY_POLL`, and `memfd_create(2)` (+ `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) helpers in `tachyk-api::kernel_tune`.
  - Pure-Rust `AF_NETLINK` client (`RtNetlinkClient` for `RTM_GETLINK`/`RTM_GETROUTE`/`RTM_NEWLINK` and `NftBatchBuilder` + `probe_nf_tables_available` for `NETLINK_NETFILTER`) in `tachyk-net::netlink`, measured at **23.24 µs/iter** vs **2,783.02 µs/iter** for `ip` subprocesses (**119.8x faster**, zero process forks on Linux 6.12).
  - Wired opt-in `SockmapDataplane` into `tachyk net --sockmap` via `L4ProxyServer::bind_with_sockmap`, upgrading its fallback path to `splice(2)` and exposing `tachyk_sockmap_redirects_total`, `tachyk_sockmap_fallback_total`, and `tachyk_service_dataplane_info`.
  - Added Linux `open_tree(2)` + `mount_setattr(2)` (`MOUNT_ATTR_IDMAP`) fast path for pod `fsGroup` volume ownership in `tachyk-agent::idmap` with automatic `chown` fallback and `tachyk_volume_idmap_total{result="idmap"|"chown"}` counters.
  - Added sustained-pressure PSI eviction (`tachyk-agent::psi_eviction`, with hysteresis preventing single-spike evictions, QoS-ordered victim selection, and kernel `POLLPRI` trigger registration) and PSI-aware node filtering/scoring in `tachyk-scheduler`.
- `ROADMAP.md` with the Linux kernel performance and security phases, disaster recovery, backups, and state operations, and conformance, security, and ecosystem goals, linked from `README.md`.
- Manual `workflow_dispatch` workflow `.github/workflows/sign-existing-releases.yml` that retroactively adds Cosign keyless signature bundles and a signed `.intoto.jsonl` SLSA provenance file to the published releases `v0.1.0`, `v0.2.1`, and `v0.3.0`. It uploads only new assets, never replaces existing release files, and verifies that every pre-existing asset is unchanged.
- **Linux kernel Phase 1 performance, security, and built-in telemetry**:
  - Real runtime `pipe2` + `splice(2)` capability probe and zero-copy bidirectional L4 TCP forwarding in `tachyk-net` (`probe.rs`, `proxy.rs`) integrated with Tokio's reactor (`try_io`), with automatic fallback to `tokio::io::copy_bidirectional` and low-cardinality `tachyk_proxy_forward_bytes_total{mode="splice"|"userspace"}` counters.
  - Linux `cgroup v2` (`cpu.stat`, `memory.events`, aggregated `io.stat`), PSI (`/proc/pressure/{cpu,memory,io}`), and process self-metrics (`VmRSS`, open FDs) parsers and built-in Prometheus `/metrics` renderer & `AgentMetricsServer` in `tachyk-agent` (`metrics.rs`), plus expanded `tachyk serve` `/metrics` in `tachyk-compat` (`tachyk_kernel_feature_enabled`, `tachyk_wal_backend_info`, `tachyk_landlock_abi_version`, process RSS/FDs, and proxy forwarding counters).
  - Hardened `ZeroizingKey` memory storage in `tachyk-wal` (`kms.rs`) using page-aligned anonymous `mmap` with `MADV_DONTDUMP` and best-effort `mlock` (degrading gracefully under restricted `RLIMIT_MEMLOCK`), plus a non-fatal Linux Landlock LSM ABI version probe (`probe_landlock_abi_version`) in `tachyk-api`.
  - Container runtime kernel wins in `tachyk-agent`: race-free `pidfd_open(2)` / `pidfd_send_signal(2)` process supervision (`runtime.rs`), `overlayfs` `metacopy=on` probing with automatic fallback, and `FICLONE` -> `copy_file_range(2)` -> byte-copy fast-copy helper (`oci_image.rs`).

### Added
- `cargo xtask` repository tasks in the pure-Rust `xtask` workspace crate: `cargo xtask check` (format, clippy, tests, hygiene, and documentation checks), `cargo xtask hygiene` (repository hygiene scan), and `cargo xtask docs-check` (documentation drift gate).
- Hard documentation drift gate in CI (`cargo xtask docs-check`): every workspace crate under `crates/` must be listed in `README.md`, local links and anchors in `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `docs/*.md` must resolve, and `CHANGELOG.md` must keep an `## [Unreleased]` section and match the workspace version.
- The CI hygiene scan and documentation drift gate also run on docs-only pull requests, which keep the fast path that skips the Rust build, lint, and test steps. The fast path now also covers `assets/`, `LICENSE*`, and `NOTICE`.
- README: feature list entries for Horizontal Pod Autoscaling, WAL encryption at rest, VXLAN/WireGuard overlay peer sync and node pod CIDR allocation, and storage and log limits; bare-metal Kubernetes distribution benchmark tables (Scaleway Elastic Metal, Batch 1 and Batch 2); links to the Terraform/OpenTofu modules; CLI walkthrough version note; and release signature scope for `v0.3.0` and `v0.4.0`.
- ClusterFuzzLite continuous fuzzing (`.clusterfuzzlite/`, `.github/workflows/cflite.yml`) with three `cargo-fuzz` targets in `fuzz/`: Kubernetes YAML manifest parsing, WAL frame and snapshot decoding, and CPU/memory quantity parsing.
- Container image for `ghcr.io/tachyk/tachyk` (`Dockerfile`), built on pull requests and published from `main` and release tags by `.github/workflows/container.yml`, signed with Cosign keyless OIDC and carrying a GitHub SLSA build provenance attestation.
- `.github/CODEOWNERS` assigning `@jhelbling` as the default code owner.
- Dependabot configuration (`.github/dependabot.yml`) for weekly updates of Cargo dependencies and GitHub Actions.
- OpenSSF Scorecard workflow (`.github/workflows/scorecard.yml`) that publishes supply-chain security results, plus the Scorecard badge in `README.md`.
- Finalizer retention (`metadata.deletionTimestamp`), `ownerReferences` garbage collection (`Background`, `Foreground`, `Orphan`), and Namespace deletion lifecycle with system-namespace protection in `tachyk-compat`.
- Pod streaming subresources (`/log`, `/exec`, `/attach`, `/portforward`) with RFC 6455 HTTP/1.1 WebSocket upgrade and Kubernetes 1.38 `v5.channel.k8s.io` / `v4.channel.k8s.io` channel multiplexing, plus Service and Pod `/proxy` forwarding in `tachyk-compat`.
- `discovery.k8s.io/v1` `EndpointSlice` API discovery and OpenAPI v2 schema, deterministic `Service` `ClusterIP` / `NodePort` allocation, automatic `Endpoints` and `EndpointSlice` reconciliation, and live `*.svc.cluster.local` DNS / proxy synchronization in `tachyk-compat` and `tachyk-net`.
- Five additional live Kubernetes 1.38 conformance tests (`conformance_09` through `conformance_13`) covering Wave 1 lifecycle, streaming, and service networking features.
- `autoscaling/v1` `/scale` subresource (`GET`, `PUT`, `PATCH`), `v1/replicationcontrollers` (`rc`), `apps/v1/controllerrevisions`, and full Apps/Batch controller reconciliation loops (`Deployment` RollingUpdate/rollback, `ReplicaSet`, `ReplicationController`, `StatefulSet` ordinals/PVCs, `DaemonSet`, `Job`, and `CronJob`) in `tachyk-compat`.
- Standalone `downwardAPI` volumes, combined `projected` volumes (`configMap`, `secret`, `downwardAPI`, `serviceAccountToken`) with atomic `..data` symlink layout, and Kubernetes `$(VAR_NAME)` / `$(LITERAL)` env and command/args expansion in `tachyk-agent`.
- Five additional live Kubernetes 1.38 conformance tests (`conformance_14` through `conformance_18`) covering Wave 2 controllers, `/scale`, projected/downwardAPI volumes, and env expansion.
- ServiceAccount `/token` (`authentication.k8s.io/v1` `TokenRequest`) signed compact HS256 JWT issuance via `aws-lc-rs`, `authorization.k8s.io/v1` `SubjectAccessReview`/`SelfSubjectAccessReview`/`LocalSubjectAccessReview` backed by `RbacEngine`, `certificates.k8s.io/v1` `CertificateSigningRequest` (`/approval`) & `v1beta1` `ClusterTrustBundle`/`PodCertificateRequest`, and `admissionregistration.k8s.io/v1beta1` `MutatingAdmissionPolicy` + bindings in `tachyk-compat`.
- OpenAPI v3 (`/openapi/v3` and per-GV OpenAPI 3.0.0 schemas), `apidiscovery.k8s.io/v2` Aggregated Discovery (`APIGroupDiscoveryList`), `meta.k8s.io/v1` `Table` responses (`as=Table`), `?dryRun=All`, `?fieldValidation=Strict`, and base64url list pagination (`?limit`, `?continue`, `remainingItemCount`, `410 Gone`) in `tachyk-compat`.
- `ResourceQuota` enforcement and live `status.used` accounting, `LimitRange` container defaulting and `min`/`max` validation, `PodDisruptionBudget` reconciliation and `/pods/{name}/eviction` (`429`/`201`), `PriorityClass` priority resolution, and `coordination.k8s.io/v1` `Lease` in `tachyk-compat`.
- Five additional live Kubernetes 1.38 conformance tests (`conformance_19` through `conformance_23`) covering Wave 3 auth/admission, API machinery, and cluster policy resources.
- Kubernetes v1.38 wire-level client compatibility in `tachyk-compat`: zero-dependency `application/vnd.kubernetes.protobuf` (`k8s\0` + `runtime.Unknown`) request decoding, negotiated `apidiscovery.k8s.io/v2` (`v2`/`v2beta1`) `Content-Type` headers on `/api` and `/apis`, boolean/numeric/default-false `fieldSelector` matching (including `spec.unschedulable=false`), cluster bootstrap resources (system namespaces, `default/kubernetes` Service `10.96.0.1:443`, automatic `ServiceAccount "default"` and `ConfigMap/kube-root-ca.crt`), full `rbac.authorization.k8s.io/v1` CRUD/discovery (`ClusterRole`, `ClusterRoleBinding`, `Role`, `RoleBinding`) with `categories: ["all"]`, native `tachyk-agent` `Node` projection into `/api/v1/nodes`, `WatchListClient` (`sendInitialEvents=true` + `k8s.io/initial-events-end="true"` `BOOKMARK`), `WatchHub` history replay on `resourceVersion` resume with `410 Expired` error frames, complete `ResourceQuota` `status.used` accounting + Protobuf decoding, real UTC RFC 3339 timestamps, and K8s Pod scheduling/status bridging with `tachyk-agent` plus `/api/v1/nodes/{name}:10250/proxy/pods`.
- Single-command worker node onboarding (`tachyk join`) and machine-readable benchmark output (`tachyk bench --json`) in `tachyk-cli`.
- Expanded Kubernetes 1.38 API discovery (`autoscaling/v1`, `autoscaling/v2`, `flowcontrol.apiserver.k8s.io/v1`, `node.k8s.io/v1` `RuntimeClass`, `networking.k8s.io/v1` `Ingress`, `events.k8s.io/v1`) and zero-dependency protobuf decoders covering core, workload, policy, admission, and certificate resources in `tachyk-compat`.
- Projected `ClusterTrustBundle` and `PodCertificate` volumes with `maxExpirationSeconds` validation, `kube-root-ca.crt` ConfigMap reconciliation, `downwardAPI` resource-field divisor support, and `terminationMessagePath` bind-mounting with `FallbackToLogsOnError` in `tachyk-security`, `tachyk-compat`, and `tachyk-agent`.
- Live container startup, liveness, and readiness probe execution (HTTP, HTTPS with TLS skip-verify and `aws-lc-rs` provider initialization, TCP, and OCI `exec`), `postStart`/`preStop` lifecycle hooks, `dnsConfig` `/etc/resolv.conf` mounting, and OCI container status tracking for `pods/exec` and named-port resource `/proxy` in `tachyk-agent` and `tachyk-compat`.
- Security and conformance hardening across admission and workload controllers: `AdmissionReview` `kind`/`subResource`/`userInfo` population, CEL `matchConditions` compilation/evaluation, cross-node webhook backend resolution via Pod `status.hostIP`, Job `podFailurePolicy` / `backoffLimitPerIndex` / `failedIndexes`, PDB `disruptedPods`, `Orphan` ownerReference handling, `EndpointSlice` `managed-by` labels, Pod sysctl / `PodInitializing` / spec-only `generation` semantics, and non-negative POSIX WebSocket `exec` exit codes.
- Wave 7 Kubernetes 1.38 conformance fixes across networking, node, apps/auth, scheduling, and storage: TCP DNS with PTR/SRV/`ExternalName` resolution, Pod hostname DNS, and registry watches in `tachyk-net`; per-Pod grouping of multiport `Endpoints`/`EndpointSlice` entries, `ExternalName` slice cleanup, and chunked/HTTPS proxy response decoding; an event-driven `ClusterIP`/`NodePort`/session-affinity/UDP Service proxy dataplane wired into `tachyk net`.
- Per-container probes, lifecycle hooks, termination messages, `lastState`, and gRPC health checks for multi-container Pods; runtime execution of ephemeral containers, WebSocket Pod logs, and aligned `exec` v1/v4 status frames; a shared Pod `/etc/hosts` across containers, world-writable `subPath` directories, and Pod-level `status.resources` and `observedGeneration` in `tachyk-agent` and `tachyk-compat`.
- CRD watch readiness, schema validation/defaulting, `406 Not Acceptable` for unsupported `Table` requests, and `ValidatingAdmissionPolicy` binding/status handling; PDB eviction cause and status protobuf encoding, orphan Pod adoption, `ReplicationController` `ReplicaFailure` clearing, `CronJob` scheduling ticks, and `Deployment` revision tracking; `CertificateSigningRequest` `/approval` annotation patches and dynamic RBAC evaluation for `SubjectAccessReview` and impersonation in `tachyk-compat`.
- Initial `status.phase` on `PersistentVolume` (`Available`) and `PersistentVolumeClaim` (`Pending`) creation, `fsGroup` applied to volumes, and `emptyDir` shared across containers; `/log` `limitBytes` enforcement and `Event` `source` `fieldSelector` matching on `source.component`; `LimitRange` defaulting of requests from explicit limits, resource and `hostPort` scheduling predicates, and preemption in `tachyk-compat` and `tachyk-agent`.
- Live `metrics.k8s.io/v1beta1` API (`NodeMetrics`, `PodMetrics`) backed by a lock-free side-channel metrics registry and a background Linux cgroup v2 / procfs sampler for host and container CPU and memory usage in `tachyk-agent` and `tachyk-compat`.
- Active `HorizontalPodAutoscaler` reconciler for `autoscaling/v1` and `autoscaling/v2` that runs on a background timer (default 15s), computes desired replicas from pod resource usage in the metrics registry, and scales targets through the `/scale` path, without adding locks or polling to the `tachyk-store` hot path.
- KMS envelope encryption-at-rest for WAL segments and snapshots in `tachyk-wal`: pluggable `KmsProvider` interface for external backends (Vault Transit, cloud KMS, PKCS#11 HSM), `LocalKekProvider` using AES-256-GCM, per-segment and per-snapshot data encryption keys, and KEK keyring rotation, with encryption performed in the background writer and no overhead on in-memory reads.
- Multi-node Raft HA failover and disaster-recovery test suite in `tachyk-raft`: 3-node leader kill with re-election, RPO=0, and rejoin; 5-node dual-node failure with RPO=0 and catch-up; 5-node network partition split-brain safety and convergence; and encrypted snapshot/WAL cold restore with key rotation and tamper detection.
- External gRPC CSI v1 driver client in `tachyk-agent` that talks to CSI plugins over Unix domain sockets, covering the Identity, Controller, and Node services (8 RPCs) plus CSI plugin discovery, with no additional third-party crates.
- Multi-node CNI overlay reconciler in `tachyk-net` that programs VXLAN and WireGuard tunnels and routes for cross-node Pod CIDR traffic, driven by events and off the forwarding hot path.
- CycloneDX 1.5 SBOM and in-toto SLSA v1 provenance generation (`scripts/generate-sbom-provenance.sh`) wired into the Linux and macOS release workflows alongside Cosign signing.
- Automatic per-node `spec.podCIDR` / `spec.podCIDRs` allocation in `tachyk-compat`: `tachyk serve` carves non-overlapping `/24` subnets (default) out of the cluster pod CIDR (`--cluster-cidr`, default `10.244.0.0/16`, `--node-cidr-mask-size`), keeping existing or manually configured CIDRs reserved.
- CNI overlay startup wiring in `tachyk-agent`: `tachyk agent` and `tachyk join` accept `--overlay-mode none|vxlan|wireguard`, `--overlay-interface`, `--overlay-port`, and `--overlay-wg-key-file`; when enabled, the agent runs VXLAN/WireGuard peer sync against mirrored Node objects and uses the node's `spec.podCIDR` for pod IPAM, with no overhead in the default `none` mode.
- FIPS 140-3 build profile (`fips` feature) in `tachyk-security` using the `aws-lc-rs` FIPS module, with TLS 1.3 cipher enforcement and startup validation reported as `fips=` in the `tachyk serve` banner.
- Automatic zero-downtime mTLS certificate rotation in `tachyk-security`: a reloadable server TLS configuration and `CertRotator` that watches certificate and key files and hot-swaps them for new connections without restarting `tachyk serve`.
- HashiCorp Vault Transit KMS backend in `tachyk-wal` for WAL segment and snapshot envelope encryption, selected through `TACHYK_KMS_PROVIDER` and configured with `TACHYK_VAULT_*` environment variables.
- ES256-signed ServiceAccount JWTs and OIDC discovery in `tachyk-compat`: `/.well-known/openid-configuration` and `/openid/v1/jwks` publish the issuer metadata and public signing keys for ServiceAccount token verification.

### Fixed
- **Split-brain minority write rejection in HA Raft mode**:
  - Added `WriteReplicator` on `tachyk-store::Store` and attached `RaftNode::attach_store_replicator` in `tachyk serve` so all Kubernetes HTTP shim mutations replicate through Raft quorum consensus instead of committing locally.
  - Propagated `StoreError::Replication` across all mutating Kubernetes HTTP handlers (`POST`, `PUT`, `PATCH`, `DELETE`, collection `DELETE`, and subresources) as HTTP `503 Service Unavailable` (`ServiceUnavailable`) instead of swallowing errors and returning `200`/`201`.
- **3-node HA failover and pod readiness after node loss**:
  - Split `PeerTransport` (`tachyk-raft/src/rpc.rs`) into a dedicated consensus channel plus a bounded concurrent forwarded-write pool with strict deadlines, and added bounded leader-election retry in `RaftNode::propose` so follower writes ride through leader `SIGKILL` failovers.
  - Skip nodes whose agent heartbeat is older than 15 seconds during Pod scheduling, and evict controller-owned Pods stuck on those stale nodes when at least one healthy node remains, so ReplicaSets recreate them on surviving nodes (`pod_bridge.rs`).
- Multi-version CRDs now share the canonical storage version across reads, writes, and watches, so watch events are delivered consistently across served versions in `tachyk-compat`.
- Filtered watch resume from a specific `resourceVersion` keeps pending `MODIFIED` events before a subsequent delete in `tachyk-compat`.
- Admission webhooks return HTTP `500` on fail-closed errors, `DELETE` requests and `pods/attach` pass through admission, and `namespaceSelector` matching works for cluster-scoped resources in `tachyk-compat`.
- Multi-node agents no longer delete `pod_containers` entries of Pods owned by peer nodes, container `startedAt` timestamps are preserved across restarts, and probes are isolated per container in `tachyk-agent` and `tachyk-compat`.
- Termination messages are read from the real `work/termination-log` bind mount and honor the `File` termination message policy in `tachyk-agent`.
- `preStop` hooks receive the full shutdown grace window and run on liveness kills, and `postStart` startup is retried in `tachyk-agent`.
- Corrected swapped protobuf field numbers in `ClusterTrustBundleProjection` and `CertificateSigningRequest`, and deduplicated projected `ClusterTrustBundle` PEM certificates in `tachyk-compat`.
- Pods report `ContainersNotReady` on container configuration errors in `tachyk-compat`.
- `PodCertificate` requests use the exact requested lifetime and return proper `maxExpirationSeconds` validation errors in `tachyk-security` and `tachyk-compat`.
- Pods with the default `ClusterFirst` DNS policy receive the cluster DNS Service in `/etc/resolv.conf` instead of the host resolver, and `ip_forward` and `route_localnet` are enabled for Pod and Service traffic in `tachyk-agent`, `tachyk-compat`, and `tachyk-net`.
- Remote multi-node `pods/exec` relay in `tachyk-compat` and `tachyk-agent`: `exec` requests for Pods whose OCI container runs on another node are forwarded over the store to the owning worker agent and stream stdin, stdout, stderr, and the exit code back over WebSocket (`v4`/`v5.channel.k8s.io`), while local exec keeps the direct fast path without extra overhead.
- Multi-node Pod status reports the real node `InternalIP` as `podIP` and `hostIP` instead of `127.0.0.1` in `tachyk-compat`.
- Upstream DNS discovery reads the `systemd-resolved` upstream resolver file on Ubuntu 24.04, and Cluster DNS DNAT traffic to `10.96.0.10:53` is masqueraded correctly in `tachyk-net`.
- `kubectl logs --timestamps` prepends RFC 3339 timestamps to disk-backed and synced Pod logs in `tachyk-compat`.
- OCI cgroup v2 resource limits are wired into container specs, and live in-place Pod resize updates cgroup limits without restarting containers in `tachyk-agent` and `tachyk-compat`.
- `PodCertificateRequest` objects are issued through the external signer flow, and unlabeled full watch deletes are filtered correctly in `tachyk-compat` and `tachyk-security`.
- Remaining AdmissionWebhook fixes (timeouts, `pods/attach`, response pruning, and storage migration) and `ValidatingAdmissionPolicy` `namespaceObject` binding in `tachyk-compat`.
- CRD OpenAPI v2/v3 schema publishing and strict `fieldValidation` handling in `tachyk-compat`.
- `ResourceQuota` reconciles extended resource, storage, and object count usage and resets stale status in `tachyk-compat`.
- CRD `ConversionWebhook` conversion on `GET`/`LIST` and on live watch streams before field selector filtering in `tachyk-compat`.
- StatefulSet reverse-ordinal rolling updates with revision tracking, and Deployment orphan ReplicaSet adoption, proportional scaling, rolling update bounds, and scale-down of the active ReplicaSet in `tachyk-compat`.
- Volume materialization uses temp files unique per write, `metadata.generation` is preserved across updates, and waiting init containers report `PodInitializing` in `tachyk-agent` and `tachyk-compat`.
- Explicit OCI `--root` state directory (`<work_root>/.oci-state`) is passed to `crun` across `run`, `exec`, `update`, `kill`, `delete`, exec probes, and lifecycle hooks with local state-root fallback detection in `tachyk-agent` and `tachyk-compat`.
- Admission webhook timeout errors include the webhook path and `timeout` query parameter, and OpenAPI schemas publish standard descriptions for `apiVersion`, `kind`, and `metadata` in `tachyk-compat`.
- Strict `FieldValidation` ordering and Server-Side Apply patch error formatting, CRD write-time conversion with conversion error propagation, and `ResourceQuota` extended resource enforcement with direct Pod resource update rejection in `tachyk-compat`.
- KEP-5080 ordered Namespace deletion with deletion conditions and strict revision ordering across concurrent resumed watches in `tachyk-compat`.
- Pod `metadata.generation` enforcement on create, empty update, and graceful delete, plus `events.k8s.io/v1` and `core/v1` Event mirroring and field selector support in `tachyk-compat`.
- Protobuf decoding for `PersistentVolume`, `PersistentVolumeClaim`, `PodSpec.resources`, `ServiceStatus`, `StatefulSetStatus`, and corrected `metav1.OwnerReference` wire numbers, plus `PodReadyToStartContainers` condition emission in `tachyk-compat`.
- Runtime execution of `spec.initContainers` keeping application containers waiting on init failure, and propagation of `securityContext.sysctls` into OCI `linux.sysctl` config in `tachyk-agent` and `tachyk-compat`.
- List `continue` token `410 Gone` expiration and resume support, `301` trailing-slash redirects on Pod and Service proxy `GET`/`HEAD`, `EndpointSlice` port matching by `(name, protocol)`, and Deployment rolling-update bounds with real-cluster Pending controller Pod handling in `tachyk-compat`.

### Changed
- Replaced the unmaintained `rustls-pemfile` crate with the PEM parser in `rustls-pki-types` (`PemObject`) in `tachyk-security` (RUSTSEC-2025-0134).
- Replaced the deprecated `serde_yaml` crate, and its unmaintained `unsafe-libyaml` dependency, with `serde-saphyr` 3 in `tachyk-compat` (RUSTSEC-2024-0449).
- Updated `ed25519-dalek` from 2.2.0 to 3.0.0, which moves `curve25519-dalek` from 4.1.3 to 5.1.1 (RUSTSEC-2026-0620).
- The release workflow now fails if any release file lacks a Cosign bundle, and the macOS publish job signs and uploads the CycloneDX SBOM for the macOS archives.
- GitHub Actions in `ci.yml`, `codeql.yml`, and `release.yml` are pinned to full commit SHAs, and the base images in `appliance/Dockerfile` are pinned by digest.
- Workflow `GITHUB_TOKEN` permissions follow least privilege: `codeql.yml` declares top-level `permissions: read-all`, and `release.yml` sets top-level `contents: read` while the publish jobs keep `contents: write` at the job level.
- CI skips `cargo fmt`, `cargo clippy`, and `cargo test` in the `check` job for pull requests that only change Markdown files or files under `docs/`. CodeQL does not run on those pull requests either; pushes to `main` and the weekly scan are unchanged.

### Fixed
- `decode_snapshot` no longer panics with a capacity overflow when a snapshot header declares an entry count larger than the payload can hold; such snapshots are rejected as truncated. Found by the new `decode_wal_frames` fuzz target.

## [0.3.0] - 2026-12-23

### Added
- Read-only `tachyk OS` UEFI Unified Kernel Image (UKI) and `composefs`/`EROFS` + `fs-verity` appliance pipeline (`appliance/kernel.config`, static zero-shell C PID 1 `appliance/init.c`, `appliance/composefs-build.sh`, `appliance/mkuki.sh`, TPM 2.0 PCR 7/11 manifest, and `appliance/Dockerfile`).
- Kubernetes 1.38 API conformance test suite (`crates/tachyk-compat/tests/conformance_suite.rs`), live `tachyk serve` HTTP/1.1 + HTTP/2 verification script (`scripts/k8s-conformance-live.sh`, 58/58 checks passing), and conformance documentation (`docs/conformance.md`).
- Admission webhooks (`ValidatingWebhookConfiguration`, `MutatingWebhookConfiguration`) and in-process Rust CEL `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`) with RFC 6902 JSONPatch mutation and `403 Forbidden` Status enforcement in `tachyk-compat`.
- `NetworkPolicy` (`networking.k8s.io/v1`) rule engine (podSelector, namespaceSelector, ipBlock with `except`, port ranges, default-deny, and `SockPolicy` integration) and Gateway API (`gateway.networking.k8s.io/v1` `GatewayClass`, `Gateway`, `HTTPRoute`) weighted router in `tachyk-net` and `tachyk-compat`.
- Dynamic Raft cluster membership changes (`add_voter` / `remove_voter`, single-server membership change safety, persisted peer list) in `tachyk-raft` and `tachyk join` / `tachyk leave` CLI subcommands.
- S3-compatible backup and Point-in-Time Recovery (PITR) with pure-Rust AWS SigV4 signing, local filesystem backend, CRC32 verification, `restore_to_revision` / `restore_to_timestamp` in `tachyk-wal`, and `tachyk backup` / `tachyk restore` CLI subcommands.
- Advanced scheduler constraints in `tachyk-scheduler`: required and preferred `nodeAffinity`, `podAffinity` / `podAntiAffinity`, `PreferNoSchedule` taints, `topologySpreadConstraints` (`maxSkew`, `topologyKey`), and extended GPU resource accounting (`nvidia.com/gpu`, `amd.com/gpu`).
- Zero-copy watch fan-out (`Arc<Bytes>`), `resourceVersion` resume replay without duplicates, `allowWatchBookmarks=true` K8s `BOOKMARK` frames, and HTTP/2 (`h2c` and TLS ALPN `h2`) multiplexing in the Kubernetes HTTP shim (`tachyk-compat`).
- `tachyk-security` AuthN (Bearer tokens, mTLS client CN, optional `X-Remote-User`) and K8s RBAC enforcement in the HTTP shim with standard `401 Unauthorized` and `403 Forbidden` Status responses, plus `--k8s-token` wiring in `tachyk serve`.
- Native Prometheus OpenMetrics `GET /metrics` endpoint in the Kubernetes HTTP shim exposing request counters, request duration summaries, watch stream/event gauges, store revision/key gauges, and WAL byte totals.
- Shared read-only rootfs template preparation and Linux `overlayfs` mount builder in `tachyk-agent`.
- Standard volume mounts (`emptyDir`, `hostPath`, `configMap`, `secret`, `projected`, `downwardAPI`), CSI driver lifecycle, `initContainers`, HTTP/TCP/Exec pod probes, and `logs`/`exec`/`port-forward` streaming backends in `tachyk-agent`.
- Core Kubernetes 1.38 API parity in `tachyk-compat`: full CRUD/List/Watch and discovery for `v1` (`pods`, `services`, `configmaps`, `secrets`, `namespaces`, `nodes`, `endpoints`, `events`, `serviceaccounts`, `persistentvolumes`, `persistentvolumeclaims`), `apps/v1` (`deployments`, `replicasets`, `statefulsets`, `daemonsets`), and `batch/v1` (`jobs`, `cronjobs`), plus isolated `/status` subresource handling.
- RFC 7386 JSON Merge Patch (`application/merge-patch+json`), Kubernetes Strategic Merge Patch (`application/strategic-merge-patch+json`), and Server-Side Apply (`application/apply-patch+yaml` and `application/apply-patch+json`) with `metadata.managedFields` ownership tracking, `409 Conflict` detection, `force=true` takeover, and pruning in `tachyk-compat`.
- Dynamic `CustomResourceDefinition` registry (`apiextensions.k8s.io/v1`) with live `/apis` discovery, namespaced and cluster-scoped custom resource CRUD/Patch/List/Watch, and `/status` subresources in `tachyk-compat`.
- Full Swagger 2.0 `GET /openapi/v2` discovery document covering built-in core, `apps/v1`, `batch/v1`, `apiextensions.k8s.io/v1`, and dynamically registered CRD schemas in `tachyk-compat`.
- eBPF `SOCKMAP`/`SK_MSG` zero-copy dataplane with userspace fallback in `tachyk-net`, `MADV_HUGEPAGE` staging buffers in `tachyk-store`, and `io_uring` `IORING_SETUP_DEFER_TASKRUN`/`RWF_DONTCACHE`/`RWF_ATOMIC` probes in `tachyk-wal`.
- Release artifact signing with Cosign keyless OIDC, SLSA provenance attestations, SPDX SBOM generation, and optional Apple Developer ID codesigning and notarization in the release workflow.

### Changed
- Switched `rustls` and `tokio-rustls` crypto provider from `ring` to `aws-lc-rs` across the workspace.
- Switched all 64 store shards in `tachyk-store` to `hashbrown` (`foldhash`) with a segmented prefix index and prefix-routed watch registry.
- Added `io_uring` `WriteFixed`, `RWF_DSYNC`, and sector-aligned `O_DIRECT` write support (with automatic buffered fallback) in `tachyk-wal`.
- Added pipelined parallel `AppendEntries` replication and monotonic leader-lease linearizable reads in `tachyk-raft`.

### Fixed
- Kubernetes 1.38 API conformance edge cases in `tachyk-compat`: distinct `ADDED`/`MODIFIED` watch events, optimistic concurrency `409 Conflict` on stale `resourceVersion` for `PUT` and `PUT /status`, UID and `creationTimestamp` preservation, RFC 6902 JSON Patch `test` operation (`422`), and `/apis/{group}` discovery endpoints.
- Stabilized the 3-node leader `SIGKILL` failover CLI integration test on slower CI runners (`crates/tachyk-cli/tests/cli_e2e.rs`).

## [0.2.1] - 2026-12-23

### Added
- Published Linux (`linux-x86_64`, `linux-aarch64`) and macOS (`darwin-aarch64`, `darwin-x86_64`) release archives with `SHA256SUMS` and `SHA256SUMS-darwin`.
- `install.sh` support for macOS (`Darwin`) and `shasum -a 256` verification.
- Real `asciinema` terminal walkthrough recording and `agg`-rendered GIF demo in `README.md`.

### Changed
- Decoupled `build-macos` and `publish-macos` release workflow jobs so Linux releases publish independently.

## [0.2.0] - 2026-12-23

### Changed
- Tier-1 performance pass in `tachyk-api`: buffered connection reads, zero-allocation slice parsing, single-copy response encoding, pipelined response coalescing, gated auth key conversion, and Linux `TCP_QUICKACK` re-arming.
- Pre-zeroed fixed-size WAL segments in `tachyk-wal` and shared `WalIoBackend` (`io_uring` / `pwrite+fdatasync`) with pre-zeroed log segments in `tachyk-raft`.
- Raw JSON pass-through for `GET`, `LIST`, and `WATCH` plus HTTP/1.1 keep-alive support in the Kubernetes HTTP shim (`tachyk-compat`).
- Enabled fat LTO, `panic = "abort"`, and symbol stripping in the release profile (6.3 MiB binary).
- Upgraded GitHub Actions workflows to Node 24 compatible action versions and switched macOS release builds to `macos-latest`.

## [0.1.0] - 2026-12-23

First public release.

### Added
- In-memory store with MVCC revisions and watches.
- Group-commit WAL with `io_uring` (SQPOLL) and `pwrite`+`fdatasync` fallback; snapshots.
- Raft replication with quorum-lease reads and automatic leader failover.
- API server over UDS, TCP and mTLS (TLS 1.3) with RBAC.
- Kubernetes HTTP/JSON shim (`--k8s-http`) for `kubectl` and Helm.
- Scheduler with resource fit and spread.
- Node agent with `crun`/`runc` OCI, linux-ns and sandbox runtimes; OCI image pull.
- Service networking and UDP DNS.
- `tachyk apply -f` for Kubernetes manifests.
- `tachyk bench`.
