# tachyk Roadmap

This roadmap lists what the open-source `tachyk` project has shipped and what comes next. It covers five tracks:

1. [Linux kernel performance and security](#1-linux-kernel-performance-and-security)
2. [Disaster recovery, backups, and state operations](#2-disaster-recovery-backups-and-state-operations)
3. [Conformance, security, and ecosystem](#3-conformance-security-and-ecosystem)
4. [Networking and node connectivity](#4-networking-and-node-connectivity)
5. [Developer experience and CI](#5-developer-experience-and-ci)

Status labels:

- **Shipped**: merged to `main`.
- **Remaining**: part of a phase that has started, not merged yet.
- **Planned**: not started.
- **Gated**: only started when measurements show a real need.
- **Target**: a measurable goal that has not been met yet.

Roadmap items are goals, not release commitments. Dates and scope can change. Performance and security changes land only with tests and, where the change targets speed, a measured A/B comparison on the exact commit.

## 1. Linux kernel performance and security

`tachyk` already relies on several Linux kernel features: a write-ahead log using `pwrite+fdatasync` by default with optional `io_uring` (`SQPOLL`, registered buffers, `DEFER_TASKRUN`, `RWF_DSYNC`), `SO_REUSEPORT`, `TCP_NODELAY`, per-pod `overlayfs`, cgroup v2 sampling, and `MADV_HUGEPAGE`. The phases below extend that baseline. Every feature is probed at startup and falls back to the current behavior when the kernel, capabilities, or configuration do not support it. See [Linux Kernel Tuning](docs/kernel-tuning.md) for the current baseline.

### Phase 1: Quick wins

Small, low-risk changes with measurable results. Most of this phase shipped in [PR #29](https://github.com/tachyk/tachyk/pull/29).

| Item | Change | Status |
| --- | --- | --- |
| 1.1 | Real `splice(2)` bidirectional L4 TCP forwarding with a runtime `pipe2` + `splice(2)` probe and fallback to `tokio::io::copy_bidirectional` | Shipped (PR #29) |
| 1.2 | cgroup v2 and PSI sampling: `cpu.stat`, `memory.events`, aggregated `io.stat`, and `/proc/pressure/{cpu,memory,io}` | Shipped (PR #29) |
| 1.3 | Built-in Prometheus `/metrics` for the node agent and kernel series on the `tachyk serve` `/metrics` endpoint | Shipped (PR #29) |
| 1.4 | `pidfd_open(2)` / `pidfd_send_signal(2)` container exit monitoring and signalling | Shipped (PR #29) |
| 1.5 | Landlock LSM ABI version probe | Shipped (PR #29) |
| 1.5b | Active Landlock self-sandboxing (`--landlock`) + `PR_SET_NO_NEW_PRIVS` for `tachyk serve` (and policy builder for `tachyk agent`), restricting filesystem access to the WAL directory, data directory, certificates, and sockets | Shipped |
| 1.6 | `ZeroizingKey` backed by page-aligned anonymous `mmap` with `MADV_DONTDUMP` and best-effort `mlock` | Shipped (PR #29) |
| 1.7 | `overlayfs` `metacopy=on` for pod root filesystems, with automatic fallback | Shipped (PR #29) |
| 1.8 | `FICLONE` reflink, then `copy_file_range(2)`, then byte copy for layer and root filesystem duplication | Shipped (PR #29) |
| 1.9 | Wire the existing `SockmapDataplane` (eBPF `SOCKMAP` / `SK_MSG`) into `tachyk net --sockmap` with `splice(2)` / userspace proxy fallback and Prometheus counters | Shipped |

### Phase 2: Core differentiators

Larger changes that remove userspace overhead and external command dependencies.

| Item | Change | Status |
| --- | --- | --- |
| 2.1 | Pure-Rust `AF_NETLINK` `rtnetlink` client (`RTM_GETLINK`, `RTM_GETROUTE`, `RTM_NEWLINK`) and `nf_tables` netlink prober + atomic batch wire encoder in `tachyk-net`, keeping command execution as a probed fallback | Shipped |
| 2.1b | Full cutover of `overlay.rs` VXLAN/WireGuard peer mutations (`NetlinkExecutor`, `rtnetlink` + WireGuard `NETLINK_GENERIC`) and `service_proxy.rs` atomic `nf_tables` DNAT rule commits onto the pure-Rust netlink client, with command execution as a probed fallback | Shipped |
| 2.2 | Pure-Rust eBPF Service load balancing for ClusterIP and NodePort (`cgroup/connect4`, `cgroup/connect6`, `sockops`) via `tachyk net --ebpf-lb`, with automatic fallback to netlink `nf_tables` and Prometheus metrics | Shipped |
| 2.3 | Pure-Rust eBPF NetworkPolicy enforcement on TCX/TC or `cgroup_skb` hooks via `tachyk net --ebpf-policy`, driven by `NetworkPolicyEngine` verdicts with automatic fallback, Prometheus metrics, and NetworkPolicy conformance suite | Shipped |
| 2.4 | Bring-Your-Own-CNI (`--cni=external`, `--cni-conf-dir`, `--cni-bin-dir`) with full CNI 1.0.0 `.conflist` chaining, reverse-order `DEL` rollback, dual-stack result parsing, Prometheus counters, and pure-Rust conformance suite | Shipped |
| 2.4b | `composefs` / `EROFS` image store (`--image-store auto|composefs|overlayfs`) with `fs-verity`, pure-Rust EROFS v1 builder, shared SHA-256 content-addressed backing store, automatic `overlayfs` fallback, and Prometheus metrics | Shipped |
| 2.5 | idmapped mounts (`open_tree` + `mount_setattr` + `MOUNT_ATTR_IDMAP`) for `fsGroup` volume ownership with automatic `chown` fallback and `tachyk_volume_idmap_total` metrics | Shipped |
| 2.6 | PSI-triggered eviction (`PsiEvictionMonitor` with sustained-window hysteresis, QoS victim ordering, and Linux `POLLPRI` kernel triggers) plus PSI-aware node filtering and scoring in `tachyk-scheduler` | Shipped |

### Phase 3: Moonshots

Started only when measurements show that the current path is the bottleneck.

| Item | Change | Status |
| --- | --- | --- |
| 3.0a | Pure-Rust Linux Seccomp-BPF syscall filter profiles (`tachyk serve --seccomp`, `tachyk agent --seccomp` via async-signal-safe `pre_exec`, `tachyk_seccomp_enforced`) with live Linux `EPERM` verification | Shipped |
| 3.0b | Pure-Rust cgroup v2 resource enforcement (`memory.high`, `memory.max`, `cpu.max`, `pids.max`) wired into `tachyk-agent` workload spawn/teardown and live usage reader with `tachyk_cgroup_enforcements_total` | Shipped |
| 3.0c | `TCP_FASTOPEN`, multi-listener `SO_REUSEPORT` (`bind_multi_reuseport_listeners`), and configurable socket buffer tuning in `tachyk-api::kernel_tune` | Shipped |
| 3.0d | Per-workload Linux Landlock LSM filesystem confinement (`tachyk agent --landlock`, async-signal-safe `pre_exec` ruleset enforcement, private per-pod `TMPDIR`, `tachyk_landlock_enforcements_total`) with live Linux `EACCES` verification | Shipped |
| 3.0e | Process hardening via `PR_SET_DUMPABLE(0)` (`tachyk serve --no-dumpable`) and async-signal-safe `PR_CAPBSET_DROP` bounding-set drops for hardened workloads | Shipped |
| 3.1 | kTLS offload for the API server, watch fan-out, and Raft mTLS in non-FIPS builds (`--ktls off\|auto\|on`, default `off`); FIPS builds keep TLS in userspace inside the validated module. See [Linux Kernel TLS (kTLS) Offload](docs/ktls-offload.md). | Shipped |
| 3.2 | Pure-Rust XDP fast path for NodePort and ClusterIP/LoadBalancer IPv4 TCP/UDP ingress (`tachyk net --xdp-nodeport [--xdp-iface <iface>]`) with Native/Generic mode detection, paired TCX egress rev-NAT, `ClientIP` session affinity, healthy-endpoint map sync, and automatic proxy fallback | Shipped |
| 3.3 | `io_uring` network receive with provided buffer rings for large watch fan-out | Shipped, opt-in (`--io-uring-net auto` or `on`, default `off`). Dedicated-CPU A/B on Hetzner ccx33, Linux 7.0.0-56, 1000 watchers: median watch delivery 152,363 events/s vs 154,252 events/s on Tokio/epoll (-1.2%), median ping throughput 159,408/s vs 181,344/s (-12.1%), median watch p95 3,743 us vs 4,780 us (-21.7%), median p99 4,972 us vs 5,743 us (-13.4%) |
| 3.4 | `memfd_secret` storage for key material as optional hardening, with fallback to `mlock`ed `MADV_DONTDUMP` memory and zeroization on drop (`--secret-memory auto\|memfd-secret\|mmap`, `tachyk_secret_memory_*` metrics, fallback warning and `host.secret_memory` doctor check) | Shipped |

### Out of scope

These kernel features were evaluated and are not planned, because they bring no demonstrated benefit for `tachyk` or add risk: `sched_ext`, `futex_waitv`, `MSG_ZEROCOPY` for watch fan-out, THP `always`, `mseal`, and XDP for the control plane. Metrics stay built into `tachyk serve` and `tachyk agent`; there is no separate exporter process.

## 2. Disaster recovery, backups, and state operations

### Shipped and verified

| Capability | Details |
| --- | --- |
| Virtual sub-clusters (`tachyk cell` / Cells) | Lightweight isolated virtual Kubernetes control planes with dedicated store/WAL and CA/kubeconfig in sub-second time, `--idle-timeout` auto-sleep with transparent wake-on-request TCP proxy, instant hardlink `snapshot`/`clone`, and scoped host-namespace workload syncing (see [Virtual Sub-Clusters](docs/cells.md)). |
| Zero-config pod-to-pod mTLS & SPIFFE identity | Built-in pure-Rust SPIFFE CA issuing ECDSA P-256 X.509-SVIDs and ES256 JWT-SVIDs, automatic `/var/run/secrets/spiffe.io` projection (`--enable-pod-mtls` or `tachyk.dev/spiffe-identity: "true"`) with `0600` key permissions and atomic pre-half-TTL rotation, `/.well-known/spiffe-bundle` & `/api/v1/spiffe/bundle`, `tachyk spiffe inspect|bundle`, and Prometheus metrics (see [Pod-to-Pod mTLS and SPIFFE Workload Identity](docs/spiffe-mtls.md)). |
| Strict multi-tenancy enforcement | Admission-time `ResourceQuota` (create/update + live `status.used`), `LimitRange` (`Container`/`Pod`/`PersistentVolumeClaim` + `maxLimitRequestRatio`), Pod Security Standards (`baseline`/`restricted`), `--multi-tenancy-isolation` cross-namespace DNS/NetworkPolicy isolation, and atomic `tachyk tenant create` scaffolding (see [Strict Multi-Tenancy Enforcement](docs/multi-tenancy.md)). |
| Encrypted scheduled S3 backups & DR | `tachyk backup create\|list\|prune\|keygen`, `tachyk restore`, and scheduled `tachyk serve` S3 backups with pure-Rust SigV4, client-side AEAD encryption (`AES-256-GCM`/`ChaCha20-Poly1305`), SHA-256 manifest verification, count-based and tiered (hourly/daily/weekly) retention pruning, S3 Object Lock immutability, and Prometheus metrics (see [Encrypted S3 Backup and Disaster Recovery](docs/backup-restore.md)). |
| WAL snapshots | Atomic binary snapshots with CRC32, followed by WAL compaction; recovery replays valid WAL frames and truncates torn tails. |
| Full cluster restore | `tachyk restore --src <uri> [--target-rev <N> \| --target-time <RFC3339>]` restores to the latest state, an exact revision, or a point in time. |
| Built-in OCI registry mirror & air-gap bundles | Pure-Rust OCI Distribution v2 pull-through cache (`tachyk registry serve`), SHA-256 digest verification, single-flight dedup, LRU quota eviction, `--offline` mode, `--registry-mirror`, and OCI Image Layout `tachyk image export`/`import` bundles (see [Registry Mirror](docs/registry-mirror.md)). |
| Raft quorum and split-brain protection | Mutating requests on a minority node that has lost quorum fail with `503 Service Unavailable` instead of being accepted, and the minority reconciles with the majority after the partition heals ([PR #30](https://github.com/tachyk/tachyk/pull/30)). Pre-vote and leader-lease checks prevent stale reads and split-brain writes. |
| Raft mutual TLS by default | Shipped on main for v0.6.0: multi-member Raft clusters require mutual TLS between peers; `--insecure-raft-plaintext` is an explicit opt-in for isolated networks. See [Raft High Availability](docs/raft-ha.md#5-cli-flags--subcommands). |
| Failure-domain awareness for Raft HA | `--failure-domain` records each node's zone, site, or rack; `tachyk doctor` checks `cluster.failure_domains`, and `tachyk status --format json` reports named conditions. See [Raft High Availability](docs/raft-ha.md#7-failure-domains-and-voter-placement). |
| Live node & cluster migration (`tachyk migrate`) | `tachyk migrate node` cordons and drains a node, reschedules workloads onto eligible Ready nodes, verifies readiness, and automatically rolls back pod bindings and cordoning on failure. `tachyk migrate cluster` transfers namespace or full state between clusters or data directories with `--dry-run`, SHA-256 + CRC32 readback verification, and `--atomic-cutover` with rollback on error. |
| Multi-cluster DR federation (`tachyk dr`) | Active-passive cross-cluster disaster recovery with monotonic split-brain fencing epochs (`primary`/`standby`/`fenced`), continuous incremental and snapshot replication over direct `tachyk-api`/mTLS or AEAD-encrypted S3 SigV4 streams, CRC32 + SHA-256 batch verification, RPO/revision lag monitoring (`tachyk dr status`), controlled failover (`tachyk dr failover --dry-run|--force`), zero-data-loss failback/switchback (`tachyk dr failback`), and built-in Prometheus metrics (see [Multi-Cluster DR Federation](docs/dr-federation.md)). |
| Versioned platform packages & GitOps CI (`tachyk platform`) | Pure-Rust `tachyk platform` CLI (`init`, `validate`, `catalog`, `render`, `diff`, `upgrade`) backed by `schemas/tachyk-platform.schema.json` to render deterministic, version-pinned Argo CD or Flux GitOps repositories (monitoring + embedded tachyk dashboards, logging, policies, optional backups, built-in Gateway API + ACME + the tachyk web UI) with per-cluster and per-Cell version pinning and GitHub Actions / GitLab CI drift and upgrade-PR templates (see [Versioned Platform Packages](docs/platform-packages.md)). The core remains under Apache-2.0; [Editions](docs/platform-packages.md#editions) lists the additions in the Enterprise Edition. See also the [live Argo CD and Flux recordings](docs/platform-packages.md#live-argo-cd-and-flux-recordings). |
| Read-only WAL & incident replay (`tachyk replay`) | `tachyk replay` inspects live data directories (including KMS-encrypted WALs) and PITR backup archives in strict read-only sandboxed mode with revision/timestamp/prefix filters, `table` or `json` output, and verified binary snapshot export (`--export-snapshot`). |
| Named snapshots, diff, and atomic rollback (`tachyk rollback`) | Save named point-in-time snapshots (full, `--prefix`, or Kubernetes `--namespace` scoped) with CRC32 + SHA-256 integrity verification, inspect and diff live state against any snapshot, and atomically restore while keeping revisions monotonic, emitting watch events, creating automatic `pre-rollback-*` safety snapshots, and exporting Prometheus metrics (see [Named Snapshots and Atomic Rollback](docs/rollback.md)). |

See [Store and WAL](docs/store-and-wal.md) and [Raft High Availability](docs/raft-ha.md).


## 3. Conformance, security, and ecosystem

| Area | Details | Status |
| --- | --- | --- |
| Kubernetes 1.38 API compatibility | Live HTTP/1.1 and HTTP/2 API conformance checks, documented in [Kubernetes 1.38 API Conformance](docs/conformance.md). | Shipped |
| Kubernetes 1.38 full-cluster conformance | Official Kubernetes v1.38.0 `[Conformance]` suite (467 specs), run with `hydrophone`: 467/467 passed on 2026-12-26 (3-node Scaleway `DEV1-L`, tachyk v0.4.0); the latest complete run, on 2026-12-30 (3-node Hetzner Cloud, main commit `53362dc`, binary SHA-256 `ad892d8301c417ba80f08df5ab9267827472feb84a9dba4b4c3695278d24606e`), passed 467/467. That run is on main, not a release, and it is not CNCF-certified. Pass 467/467 again on the current release, publish the full report, and keep later releases passing. No CNCF certification claim. See [conformance](docs/conformance.md). | Target |
| OpenSSF Scorecard | Scorecard workflow on `main` with results published to code scanning and api.scorecard.dev. | Shipped |
| Supply-chain hardening (Decision 018) | Cosign verification on by default in the install script, signed release installer, pure-Rust tachyk verify, signed upgrades, and a scheduled Rekor transparency monitor. Layer 2 adds a node image-signature policy. Layer 3 adds identity-wide [Rekor monitoring](docs/security/rekor-monitor.md) with a published report, and an Enterprise offline LTS channel verified offline. | Shipped |
| Cosign and SLSA release signing | Keyless Cosign signatures and SLSA provenance for release files. Releases `v0.1.0`, `v0.2.1`, and `v0.3.0` are signed retroactively by the `sign-existing-releases.yml` workflow. See [Verifying Release Signatures](README.md#verifying-release-signatures). | Shipped |
| Package-manager distribution | Homebrew formula, Debian `.deb` and RPM `.rpm` packages in the release pipeline, Nix flake, systemd unit, and a Cosign-verified install script. See [Installation](docs/installation.md). | Shipped |
| CI/CD templates | Issue and pull request templates for the repository (`.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md`), and the reusable workflow `.github/workflows/reusable-deploy-tachyk.yml` with caller workflows in `templates/ci/` for projects that deploy `tachyk`. | Shipped |
| Built-in Prometheus `/metrics` | Prometheus metrics served directly by `tachyk serve` and `tachyk agent`, including kernel, cgroup v2, and PSI series. | Shipped |
| Cluster Node Autoscaler | Pure-Rust `NodePool` autoscaler (`tachyk autoscaler`) with blank-OS `#cloud-config` bootstrap, Hetzner Cloud API v1 provider, OpenStack Nova provider ([integration guide](docs/openstack.md#9-native-nova-and-keystone-integration)), and cooldown-based cordon/drain/delete scale-down. See [Autoscaling](docs/autoscaling.md). | Shipped |
| Built-in Local-Path CSI & VolumeSnapshots | Out-of-the-box `tachyk-local-path` default `StorageClass`, dynamic PV provisioning (`WaitForFirstConsumer`/`Immediate`, node affinity, `Delete`/`Retain`, quotas, online expansion), and `snapshot.storage.k8s.io/v1` atomic CoW/SHA-256 snapshots and restore via `PVC.spec.dataSource`. See [Storage](docs/storage.md). | Shipped |
| Grafana dashboards | Published Grafana dashboards built on the built-in `/metrics` series, in [`dashboards/`](dashboards/README.md) and validated by `cargo xtask dashboards-check`. See [Observability](docs/observability.md). | Shipped |
| Gateway API L7 ingress and automatic ACME TLS | Built-in pure-Rust HTTP/1.1, HTTP/2, TLS SNI, and WebSocket reverse proxy for `GatewayClass`, `Gateway`, `HTTPRoute`, `TLSRoute`, and `GRPCRoute`, with RFC 8555 ACME v2 (`HTTP-01`, `TLS-ALPN-01`, pluggable `DNS-01`), cluster-replicated encrypted certificate storage, and zero-downtime renewal. See [Gateway API L7 Ingress and ACME TLS](docs/gateway-api-acme.md). | Shipped |
| Secrets encryption at rest | Per-secret envelope encryption (`AES-256-GCM` / `ChaCha20-Poly1305`) with resource-bound AAD, `EncryptionConfiguration` YAML/JSON, KMS v2 Unix socket provider, and zero-downtime `tachyk secrets rotate` CLI. See [Secrets Encryption at Rest](docs/secrets-encryption.md). | Shipped |
| Secure product defaults | Starting with v0.6.0, `tachyk serve` enforces restricted Pod Security, default seccomp, user namespaces where supported, and audit logging by default. See [Secure Product Defaults](docs/security/secure-defaults.md). | Shipped |
| Short-lived serving certificates and join tokens | Automatic renewal of serving certificates as 7-day certificates, plus library support for single-use 24-hour join tokens. See [Short-Lived Credentials and Join Tokens](docs/security/short-lived-credentials.md). | Shipped |
| Zero-downtime rolling upgrades | Native `tachyk upgrade plan|apply|status|rollback` with Raft leader step-down, SHA-256 artifact verification, atomic staged binary swaps, worker cordon/drain/uncordon, and automatic rollback. See [Zero-Downtime Rolling Upgrades](docs/upgrades.md). | Shipped |
| GitOps compatibility (Argo CD, Flux, Helm) | Verified CRD registration, dynamic discovery, Server-Side Apply, Watch streams with bookmarks, `/status` subresources, finalizers, and Helm v3 release Secrets. See [GitOps Compatibility](docs/gitops.md). | Shipped |
| SIEM audit log streaming | Kubernetes `audit.k8s.io/v1` policy engine, automatic Secret/token redaction, non-blocking bounded batch dispatcher, and pure-Rust Webhook, OpenTelemetry OTLP/HTTP JSON, and S3 SigV4 JSONL sinks with Prometheus metrics. See [SIEM Audit Log Streaming](docs/audit-streaming.md). | Shipped |
| Zero-config NVIDIA CDI & GPU scheduling | Pure-Rust CDI JSON/YAML parser, host NVIDIA GPU auto-detection, MIG profile discovery, GPU time-slicing (`--gpu-time-slicing-replicas`), `nvidia.com/gpu` scheduling & exhaustion enforcement, OCI `config.json` device/mount/hook/env injection, and Prometheus GPU gauges. See [Zero-Config NVIDIA CDI & GPU Scheduling](docs/gpu.md). | Shipped |
| OIDC / SSO for `kubectl` and Kubernetes API | Pure-Rust OIDC Discovery, JWKS caching with rate-limited live key rotation, `RS256`/`ES256`/`EdDSA` JWT verification, and Kubernetes RBAC User/Group claim mapping (`--oidc-*`). See [OIDC / SSO Authentication](docs/oidc-sso.md). | Shipped |
| Linux kernel security hardening | Landlock ABI v4/v6 (FS, TCP network, IPC scoping), `PR_SET_MDWE`, ambient capability drop + locked securebits, `openat2` `RESOLVE_BENEATH` for volume `subPath`, masked `/proc` paths, KSPP sysctl verifier/applier (`--apply-kernel-sysctls`), `--strict-kernel` gate, `tachyk doctor` kernel security inventory, `io_uring` default-off, and the optional nftables host firewall (`--host-firewall`) ([docs/kernel-security.md](docs/kernel-security.md)). | Shipped |
| Kubernetes and upstream CVE coverage gate | `cargo xtask upstream-cve-check`, `security/cve-coverage/`, required per-advisory upstream assessments, a daily feed and Trivy workflow with checksum- and signature-verified Trivy, and the `tachyk doctor` Linux kernel subsystem CVE baseline. | Shipped |

## 4. Networking and node connectivity

`tachyk` already supports a WireGuard overlay for pod networking (`tachyk join --overlay-mode wireguard`), where peers and endpoints are configured per node. The optional node-to-node WireGuard auto-mesh below builds on that overlay. It is optional and off by default.

| Area | Details | Status |
| --- | --- | --- |
| CoreDNS / Kubernetes DNS 1.1.0 compatible in-memory DNS | Built-in pure-Rust UDP + TCP DNS server (`tachyk-net`) with EDNS0 (`OPT`/`BADVERS`), UDP `TC=1` truncation and TCP fallback, `dns-version.cluster.local` `TXT`, authoritative `SOA`/`NS`, dual-stack `A`/`AAAA` + `ip6.arpa` `PTR`, hot-reloaded `kube-system/tachyk-dns` and `coredns` ConfigMaps (`stubDomains`, `upstreamNameservers`, `hosts`, `Corefile`), multi-upstream failover, bounded sharded LRU+TTL positive/negative cache, and Prometheus counters. | Shipped |
| Optional node-to-node WireGuard auto-mesh | Automatic WireGuard key exchange during `tachyk join`: a joining node generates its key pair locally, sends only its public key to the control plane, and receives the current peer set. The control plane handles peer discovery and distributes endpoint updates when a node's address changes, so nodes in hybrid-cloud, on-premises, and edge environments reach each other over encrypted tunnels without manual peer configuration. An optional relay fallback forwards traffic through a control-plane node for nodes behind NAT that cannot reach each other directly. Scope limit: this is node-to-node connectivity only. It is not a full client VPN and does not include global relay networks, laptop clients, or exit nodes. Existing Tailscale or Headscale deployments stay compatible and can run alongside it. | Shipped (optional, off by default) |
| Automatic pod and overlay MTU | The built-in CNI detects the uplink MTU and subtracts VXLAN or WireGuard overhead for pod interfaces, veth pairs, the pod bridge, and the overlay device. Overrides with `--pod-mtu` and `--overlay-mtu`, or Terraform `pod_mtu` and `overlay_mtu`; `tachyk doctor` warns when an override is too high. See [Networking](docs/networking.md#pod-and-overlay-mtu). | Shipped |

## 5. Developer experience and CI

| Area | Details | Status |
| --- | --- | --- |
| Local development and CI cluster mode (`tachyk dev`) | Zero-config single-node local Kubernetes cluster (`tachyk dev [up\|down\|status\|kubeconfig\|reset]`) with auto-generated PKI and kubeconfig, optional `~/.kube/config` merge/restore, automatic port selection, `--detach`, `--ephemeral`, `--apply`, `--wait-ready`, and multi-cluster `--name` isolation. See [Local Development and CI](docs/local-dev.md). | Shipped |
| Diagnostics (`tachyk doctor`, `tachyk support-bundle`) | Host and cluster preflight and health checks with remediation hints (`--format text\|json`, `--strict`), hardening and compliance profile (`--profile hardening`, `--format text\|json\|sarif`, CIS Kubernetes Benchmark v2.0 mappings), and anonymized deterministic support bundles with default-on secret redaction, optional IPv4 masking, and SHA-256 manifest. See [Diagnostics](docs/diagnostics.md). | Shipped |

## Contributing

Proposals and bug reports go to [GitHub Issues](https://github.com/tachyk/tachyk/issues). See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
