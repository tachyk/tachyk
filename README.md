# tachyk

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/tachyk/tachyk/actions/workflows/ci.yml/badge.svg)](https://github.com/tachyk/tachyk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tachyk/tachyk)](https://github.com/tachyk/tachyk/releases)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18816/badge)](https://www.bestpractices.dev/projects/18816)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/tachyk/tachyk/badge)](https://scorecard.dev/viewer/?uri=github.com/tachyk/tachyk)
[![Helm compatibility](https://github.com/tachyk/tachyk/actions/workflows/helm-matrix.yml/badge.svg)](https://github.com/tachyk/tachyk/actions/workflows/helm-matrix.yml)

RAM-first, Kubernetes-compatible container orchestrator in Rust.

A single binary that contains the
control plane, scheduler, node agent, service networking and Raft replication.
The published v0.5.1 Linux x86_64 executable is 22,394,608 bytes (21.36 MiB);
its tar.gz download is 8,989,467 bytes (8.57 MiB). The Linux binaries are
dynamically linked against glibc. The earlier 6.7 MiB release + LTO measurement
describes a different build, not this published artifact.
State lives in memory and is made durable by an async group-commit WAL using
`pwrite` + `fdatasync` by default, with optional `io_uring`. No etcd, no external database.

- Sub-millisecond reads (38 µs p50 over UDS, 8 threads) and 17.8 MiB idle RSS
- Group-commit WAL with `pwrite` + `fdatasync` by default and opt-in `io_uring` (`--enable-io-uring`; `SQPOLL`, `DEFER_TASKRUN`, `RWF_DONTCACHE`, `RWF_ATOMIC`), `fdatasync` barrier per batch, `MADV_HUGEPAGE` staging buffers, S3-compatible PITR backups, read-only WAL timeline replay (`tachyk replay`), and live node/cluster state migration (`tachyk migrate`)
- 3-node Raft HA with mutual TLS between peers by default, quorum-lease reads, sub-second leader failover, and dynamic `tachyk join` / `tachyk leave` membership changes
- Kubernetes 1.38 HTTP/1.1 + HTTP/2 shim (JSON and Kubernetes Protobuf requests): core/`apps/v1`/`batch/v1` resources, dynamic CRDs (`apiextensions.k8s.io/v1`), Server-Side Apply, `/status`, `/openapi/v2`, admission webhooks + in-process Rust CEL, and 58/58 live API conformance checks passing
- OCI runtime support (`crun`) with a pure-Rust `composefs`/`EROFS` content-addressed image store (`--image-store auto|composefs|overlayfs`, SHA-256 deduplication, `fs-verity`, automatic `overlayfs` fallback), built-in OCI Distribution v2 pull-through registry mirror (`tachyk registry serve`, `--registry-mirror`, `--offline`, and air-gapped `tachyk image export`/`import` bundles), standard volumes, CSI lifecycle, `initContainers`, probes, `logs`/`exec`/`port-forward`, `NetworkPolicy`, Gateway API, and eBPF `SOCKMAP` dataplane
- Advanced scheduler constraints: node/pod affinities, `PreferNoSchedule` taints, topology spread, and GPU resource accounting (`nvidia.com/gpu`, `amd.com/gpu`)
- Horizontal Pod Autoscaling & Cluster Node Autoscaler: active `HorizontalPodAutoscaler` reconciler (`autoscaling/v1`/`v2`, `metrics.k8s.io/v1beta1`) plus a pure-Rust cloud Node Autoscaler (`tachyk autoscaler`) with blank-OS Cloud-Init bootstrapping, Hetzner Cloud provisioning, OpenStack Nova provisioning, and cooldown-based cordon/drain/scale-down
- Pod networking: built-in `tachyk-net` (`--cni=builtin`, default) with deterministic IPAM, pure-Rust `AF_NETLINK` VXLAN/WireGuard overlays (`--overlay-mode vxlan|wireguard`) with optional node-to-node WireGuard auto-mesh and NAT relay fallback (`--wg-auto-mesh`, `--wg-relay`), atomic `nf_tables` service proxy, eBPF `SOCKMAP`/`SK_MSG` (`--sockmap`), eBPF ClusterIP/NodePort LB (`--ebpf-lb`), automatic pod and overlay [MTU sizing](docs/networking.md#pod-and-overlay-mtu) from the uplink MTU (overrides: `--pod-mtu`, `--overlay-mtu`), opt-in XDP NodePort/ClusterIP ingress fast path (`tachyk net --xdp-nodeport [--xdp-iface <iface>]`, native/generic detection with proxy fallback), eBPF TCX/TC/cgroup `NetworkPolicy` (`--ebpf-policy`), Kubernetes DNS 1.1.0 / CoreDNS-compatible in-memory UDP+TCP DNS (EDNS0, dual-stack, stub domains, hot-reloaded ConfigMap, LRU+TTL cache), `NetworkPolicy`, and Gateway API, or Bring-Your-Own-CNI (`--cni=external`) with full CNI 1.0.0 `.conflist` chaining for Cilium, Calico (BGP), Flannel, and Multus/SR-IOV (see [Networking](docs/networking.md))
- Encryption at rest (enabled by default; auto-generates `<data-dir>/secrets.key` mode `0600` on first start): per-secret envelope encryption (AES-256-GCM / ChaCha20-Poly1305) for Kubernetes `Secret` objects with resource-bound AAD, Kubernetes `EncryptionConfiguration` YAML/JSON, KMS v2 Unix socket provider, zero-downtime `tachyk secrets rotate` CLI, plus WAL/snapshot KMS encryption (Vault Transit, cloud KMS, PKCS#11 HSM)
- Secure workload defaults in v0.6.0: restricted Pod Security Admission, default seccomp and user namespaces, and a rotating security audit log. See [Secure Product Defaults](docs/security/secure-defaults.md) and [Breaking security defaults](docs/upgrades.md#breaking-security-defaults).
- Storage and log limits (`/log` `limitBytes`, PV/PVC status, `fsGroup`, shared `emptyDir`), scheduling predicates, `LimitRange` defaulting and preemption, and `metrics.k8s.io/v1beta1` node and pod resource metrics
- mTLS (TLS 1.3 via `aws-lc-rs`), required by default between multi-member Raft peers, with automatic certificate hot-rotation (`CertRotator`) and two-phase CA rotation (`tachyk cert rotate-ca`), optional FIPS 140-3 build profiles (`--features fips` / `--features fips-module`), K8s RBAC, Linux Landlock (`--landlock`) + Seccomp-BPF (`--seccomp`) self-sandboxing, `memfd_secret(2)` key storage for long-lived private keys with an automatic, logged locked-memory fallback (`--secret-memory`, reported by `tachyk doctor`), pure-Rust cgroup v2 enforcement, Prometheus `/metrics`, Cosign/SLSA signed releases, and a read-only `tachyk OS` UKI + `composefs` appliance (`appliance/`)
- Opt-in [OpenStack Nova and Keystone integration](docs/openstack.md#9-native-nova-and-keystone-integration) (`--cloud-provider openstack`, default `none`): node metadata, removal of nodes whose Nova servers were deleted, and worker autoscaling. Available on main, in next release.
- Optional [Linux kernel TLS](docs/ktls-offload.md) (`--ktls off|auto|on`, default `off`): offloads TLS records after a userspace `rustls` handshake, with fallback to userspace `rustls`. Disabled in FIPS builds. In the measured software-only benchmark, kTLS reduced userspace CPU but increased total CPU and lowered throughput. Available on main, in next release.
- Signed installation and upgrades: Cosign verification by default in `install.sh`, offline `tachyk verify`, and `tachyk upgrade` that refuses unsigned or tampered artifacts. Available on main, in next release. See also the public [Rekor transparency monitor](docs/security/rekor-monitor.md).

> Status: v0.6.0. APIs and on-disk formats may change before 1.0.

## See it in action

[![Live rolling upgrade of a three-node tachyk cluster](assets/tachyk-live-upgrade.jpg)](https://tachyk.dev/#rolling-upgrade)

[Watch the live rolling upgrade](https://tachyk.dev/#rolling-upgrade) of a three-node cluster from `v0.5.0` to `main` (`6d99f963`): all 7 steps succeeded; in-cluster load generators recorded 0 failed requests out of 4,538 API requests and 0 out of 4,538 Service requests during the upgrade, and 0 out of 586 for each afterwards, when all 3 nodes reported both peers as up.

Live terminal recordings from 2026-12-31 show [Argo CD and Flux deploying versioned platform packages](docs/platform-packages.md#live-argo-cd-and-flux-recordings): both engines deploy package 1.0.0, upgrade it to 1.1.0, and correct drift. See [Versioned Platform Packages](docs/platform-packages.md) for the guide.

## CLI walkthrough

Real 23-second terminal recording, captured on `tachyk 0.2.0` (`6.3 MB` release binary, Linux x86_64, 8 vCPU, `io_uring` SQPOLL). The current release is `v0.5.1`. The recording shows:
binary check, control-plane start (29 ms, 18.4 MiB RSS), durable Kubernetes YAML apply (6.6 ms),
8-thread UDS benchmark (335k reads/s, 81.9k durable writes/s), and `SIGTERM` WAL recovery (215,006 frames in 204 ms).

[![tachyk CLI walkthrough](assets/tachyk-cli-demo.gif)](https://tachyk.dev/#walkthrough)

[Open the interactive, copyable asciinema player on tachyk.dev](https://tachyk.dev/#walkthrough)

## Architecture

The `tachyk` binary contains two API front ends that share one in-memory store.
`kubectl` and Helm use the Kubernetes HTTP API; the `tachyk` CLI, node agents,
and networking process use a binary protocol. The store is made durable by a
write-ahead log and, in a high-availability cluster, replicated with Raft over mutual TLS by default.
Scheduler, node agents, and networking react to changes in that store.

```mermaid
flowchart TD
    kube["kubectl / Helm"] -->|HTTP: JSON or Protobuf| http["Kubernetes HTTP API<br/>RBAC, admission, watch"]
    cli["tachyk CLI"] -->|Binary protocol| bin["Binary API<br/>UDS / TCP / mTLS"]
    http --> store["In-memory MVCC store"]
    bin --> store
    store <-->|HA only| raft["Raft, typically 3 or 5 voters"]
    store --> wal["Group-commit WAL and snapshots"]
    sched["Scheduler and controllers"] <-->|Watch and update| store
    agent["Node agent<br/>crun, network namespaces"] <-->|Watch pods, report status| bin
    net["Networking<br/>CNI, overlays, services, DNS"] <-->|Watch services and pods| bin
```

[Cells](docs/cells.md) run isolated Kubernetes control planes, each with its own
store and certificate authority. See [Architecture](docs/architecture.md) for
the request paths and the responsibility of every workspace crate.

Workspace crates: `tachyk-wal`, `tachyk-store`, `tachyk-api`, `tachyk-raft`,
`tachyk-scheduler`, `tachyk-agent`, `tachyk-net`, `tachyk-security`,
`tachyk-compat`, `tachyk-cli`; `xtask` holds the repository checks.

## Benchmarks

Measured 2026-12-23 on a Scaleway `GP1-S` instance (`fr-par-1`):
AMD EPYC (7402P), 8 dedicated vCPU, 31 GiB RAM, no swap, Ubuntu 24.04 LTS,
Linux 6.8.0, 279 GiB local virtio volume (ext4). `fio` 4K write +
`fsync=1` at QD1: 98 IOPS, p99 18.74 ms. All systems ran on the same
instance and volume: `tachyk 0.1.0`, `etcd v3.7.5`, and
`kube-apiserver v1.38.0` backed by local `etcd v3.7.5`.
8 client threads, 256 B values.

The 17.8 MiB single-node idle RSS and the 69.43 MB bare-metal Batch 2 idle
RSS are different test setups, not interchangeable values. Batch 2 used build
`v0.4.0-prep f0f46ab` (the executable reported 0.3.0). See the tables and
methodology below before comparing results.

### Single node

| System | Read (ops/s, p50) | Hot write (ops/s, p50) | Durable write, fdatasync (ops/s, p50 / p99) | Idle RSS |
| --- | ---: | ---: | ---: | ---: |
| tachyk UDS, io_uring SQPOLL | 197,306 (38.3 µs) | 160,473 (48.2 µs) | 1,037 (8.49 / 18.17 ms) | 17.8 MiB |
| tachyk TCP, io_uring SQPOLL | 122,692 (61.5 µs) | 103,375 (76.6 µs) | 1,125 (8.50 / 13.87 ms) | 17.8 MiB |
| tachyk TCP, pwrite+fdatasync | 121,159 (62.2 µs) | 115,787 (64.9 µs) | 1,074 (8.19 / 16.94 ms) | 17.8 MiB |
| tachyk mTLS TLS 1.3 + RBAC | 93,990 (69.3 µs) | 88,284 (75.2 µs) | 1,184 (8.02 / 13.74 ms) | ~18 MiB |
| etcd v3.7.5 (1 node) | 2,031 (3.63 ms) | n/a | 574 (10.38 / 138.34 ms) | 28.2 MiB |
| kube-apiserver v1.38.0 + etcd | 184 (41.32 ms) | n/a | 157 (49.45 / 84.68 ms) | 228.3 MiB |

### 3-node HA

| Metric | tachyk Raft | etcd v3.7.5 |
| --- | ---: | ---: |
| Quorum-lease read | 84,719 ops/s (86.9 µs p50) | 2,003 ops/s (3.62 ms p50) |
| Durable quorum write | 281 ops/s (p99 40.46 ms) | 284 ops/s (p99 177.12 ms) |
| Hot-batch quorum write | 12,914 ops/s (423.9 µs p50) | n/a |
| Leader SIGKILL failover | 231 ms | n/a |
| Total RSS, 3 nodes | 83.7 MiB | 112.0 MiB |

A second run on a fresh `GP1-S` instance with 5 consecutive leader
`SIGKILL`s measured failover of 308–538 ms (median 338 ms), 0 lost commits.

### Node agent cold start (second run, `crun 1.14.1`)

| Runtime | Sequential p50 | 100-pod burst |
| --- | ---: | ---: |
| OCI (`crun 1.14.1`) | 15.74 ms | 110.2 pods/s (907 ms) |
| linux-ns | 4.63 ms | 450.3 pods/s (222 ms) |
| sandbox | 3.58 ms | 405.6 pods/s (247 ms) |

Other: scheduler places 10,000 pods on 100 nodes in 79 ms; RBAC check
297.8 ns/op; 1,000 Kubernetes manifests parsed and applied in 77.32 ms.

Numbers depend heavily on storage sync latency. Run `tachyk bench` on your
own hardware before drawing conclusions.

### Bare-Metal Kubernetes Distribution Benchmarks (Scaleway Elastic Metal)

Two sequential runs on Scaleway Elastic Metal `EM-B212X-SSD` servers
(`fr-par-2`), one single-node cluster per stack, fresh Ubuntu 24.04.5 LTS
before each stack, 3 iterations per stack, medians reported. The load
generator is the same `loadbench` binary in both runs. The tachyk binary
under test is the `v0.4.0-prep` build at `f0f46ab` (reports `tachyk 0.3.0`).
The two batches ran on different physical servers with different CPU models
and different load generator placement, so compare stacks within one batch
only.

#### Batch 2: local load generator (2026-12-26 to 2026-12-27)

2x Intel Xeon E5-2640 v3 (16 cores / 32 threads), 251 GiB RAM. `loadbench`
ran on the server against `https://127.0.0.1:6443`, so no network round trip
is included. kube-burner 2.9.0 and ClusterLoader2 ran on the same server.

| Stack | Bootstrap to node Ready (s) | 80-pod burst to Ready (s) | Write CRUD c=64 (ops/s) | Read c=64 (ops/s) | Watch fan-out (events/s, p50 ms) | Control plane idle RSS (MB) | kube-burner api-density wall (s) | ClusterLoader2 pod startup P50 (ms) | ClusterLoader2 SLO failures |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| tachyk | 3.537 | 1.309 | 6,763.58 | 11,250.08 | 61,141.52 (126.79) | 69.43 | 0.31 | 905.7 | 0/3 |
| k3s v1.37.4 | 15.886 | 9.38 | 474.47 | 962.03 | 8,915.54 (5.897) | 700.6 | 17.93 | 5,866.07 | 3/3 |
| Canonical Kubernetes v1.36.8 | 77.898 | 12.301 | 2,663.58 | 10,874.99 | 6,138.53 (6.886) | 934.48 | 10.53 | 5,190.91 | 3/3 |
| Kubespray v2.32.0 (Kubernetes v1.36.4) | 425.067 | 9.501 | 2,886.03 | 10,490.35 | 6,509.59 (6.759) | 664.97 | 10.91 | 5,122.41 | 3/3 |
| KubeKey (Kubernetes v1.37.0) | 166.47 | 9.562 | 3,039.31 | 11,512.15 | 6,103.05 (7.073) | 907.2 | 10.76 | 5,158.08 | 3/3 |
| KubeEdge v1.23.1 on kubeadm | 44.662 | 124.664 | 2,954.39 | 8,746.36 | 6,758.66 (6.694) | 726.14 | 10.89 | 13,497.88 | 3/3 |
| kind v0.33.0 (Kubernetes v1.37.0) | 57.796 | 9.414 | 2,613.43 | 10,560.36 | 6,084.32 (7.58) | 525.87 | 11.14 | 6,567.05 | 3/3 |
| Minikube v1.39.0 (Kubernetes v1.37.0) | 106.917 | 9.347 | 2,791.27 | 11,283.74 | 6,209.99 (7.257) | 525.37 | 11.08 | 6,293.92 | 3/3 |
| k3d v5.9.0 (k3s v1.35.5) | 32.178 | 10.703 | 370.25 | 1,000.85 | 3,238.03 (16.757) | n/a | 126.02 | 5,913.34 | 3/3 |

Notes on Batch 2:

- Watch fan-out uses 50 watchers and 500 updates (25,000 events). tachyk delivered the highest watch throughput, 61,141.52 events/s, but also the highest watch p50 latency, 126.79 ms, while the other stacks measured 5.897 to 16.757 ms. The API negotiated HTTP/2 (ALPN `h2`), and `loadbench` enables HTTP/2. Treat the tachyk watch result as high throughput with high per-event latency in this setup.
- Read c=64: KubeKey (11,512.15 ops/s) and Minikube (11,283.74 ops/s) measured slightly above tachyk (11,250.08 ops/s).
- ClusterLoader2 SLO failures count iterations that exited with code 1 against the 5 s pod startup latency threshold.
- kube-burner recorded no pod latency samples for tachyk in the node-density job, so node-density latency is not compared here.
- k3d control plane idle RSS is `n/a`: the sampler recorded 0.0 MB in every k3d sample, with an empty process list, because k3d runs k3s inside a Docker container and the host sampler looks for a process named `k3s-server`.
- KubeEdge failed its first bootstrap attempt and was measured in a dedicated rerun on the same server class with the same local load generator setup. In that rerun, the edge copies of `kube-flannel` and `edge-eclipse-mosquitto` stayed in `CrashLoopBackOff`. All 80 benchmark pods still reached Ready in all 3 iterations, with 0 loadbench errors.
- Every comparison stack ran with its default datastore and CNI. Bootstrap timers start at each stack's own start command and include different work, for example the full Ansible playbook for Kubespray.

#### Batch 1: WAN load generator (2026-12-26)

2x Intel Xeon E5-2650 v2 (16 cores / 32 threads), 251 GiB RAM. `loadbench`
ran on a separate machine and reached the API through the server's public
IP, so the network round trip is included and is the same for every stack.

| Stack | Bootstrap to node Ready (s) | 80-pod burst to Ready (s) | Control plane idle RSS (MB) |
| --- | ---: | ---: | ---: |
| tachyk | 3.035 | 1.398 | 69.13 |
| k3s v1.37.4 | 16.953 | 23.202 | 686.6 |
| k0s v1.37.4 | 42.0 | 22.382 | 545.12 |
| MicroK8s v1.37.4 | 17.957 | 29.848 | 434.62 |
| RKE2 v1.37.4 | 140.606 | 25.296 | 926.51 |
| Talos Linux v1.15.0 | 76.403 | 7.175 | 487.33 |
| kubeadm (Kubernetes v1.38.0) | 35.689 | 24.871 | 483.23 |
| KubeOne 1.15.2 (Kubernetes v1.37.4) | 217.538 | 25.067 | 655.92 |

Notes on Batch 1:

- k3s recorded 14,093 errors, all in iteration 2. The median of 3 iterations is not set by that iteration. kubeadm recorded 1 watch error in iteration 3.
- The k0s bootstrap times were reconstructed from server logs. The Talos timer excludes writing the Talos image to disk. KubeOne bootstrap includes package installation, kubeadm init and Canal.
- All results are single-node and do not describe multi-node scheduling or control plane high availability.

### Service networking: iptables, nf_tables, and XDP + TCX

End-to-end measurement on 2026-12-29 on two dedicated-CPU Hetzner `ccx23` servers (AMD EPYC-Milan) running Linux 6.8.0-163-generic, with 4 client threads, 40,000 UDP and 40,000 TCP operations, and 0% packet loss:

| Datapath | UDP packets/s | UDP p99 | TCP requests/s |
| --- | ---: | ---: | ---: |
| `iptables` | 16,768 | 342.4 µs | 17,737 |
| `nf_tables` | 18,832 | 306.0 µs | 19,929 |
| XDP + TCX | 17,726 | 298.2 µs | 18,179 |

XDP + TCX forwarded 5.7% more UDP packets per second than `iptables` and had the lowest UDP p99 latency of the three. `nf_tables` had the highest UDP and TCP throughput. XDP + TCX is opt-in with `tachyk net --xdp-nodeport`.

In a separate single-core `BPF_PROG_TEST_RUN` microbenchmark on a dedicated-CPU Hetzner `ccx23` (Linux 6.8.0-163-generic), with one fresh packet per call, IPv4 TCP ClusterIP DNAT took 572.49 ns/packet and passing an unmatched IPv4 TCP packet took 184.30 ns/packet (median of five runs of 100,000 iterations per path; excludes syscall overhead). See [Networking](docs/networking.md) for details.

## Quickstart

```sh
# Download and verify the signed release installer, then install with Cosign verification:
curl -fsSL -o install.sh https://github.com/tachyk/tachyk/releases/download/v0.5.1/install.sh &&
curl -fsSL -o install.sh.sigstore.json https://github.com/tachyk/tachyk/releases/download/v0.5.1/install.sh.sigstore.json &&
cosign verify-blob \
  --bundle install.sh.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v0\.5\.1$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  install.sh &&
sh install.sh --version v0.5.1 --verify-cosign
```

The `--verify-cosign` flag is required by the installer published with `v0.5.1`.
The installer on `main` and in later releases built from it verifies Cosign
signatures by default and installs nothing if verification fails.

Other installation methods, including Homebrew, Debian and RPM packages, Nix,
and Cosign verification of the install script, are in [Installation](docs/installation.md).

Zero-config local development & CI cluster (auto-generates TLS certs and kubeconfig on `127.0.0.1`):

```sh
tachyk dev up --detach --wait-ready
kubectl get namespaces
tachyk dev down
```

Single node:

```sh
tachyk serve --data-dir /var/lib/tachyk
```

Start the server with the Kubernetes API to connect `kubectl` and Helm. Builds from the current source require mutual TLS and authentication; see [Kubernetes API Defaults](docs/security-and-compat.md#kubernetes-api-defaults). Skip the first command if the certificates already exist.

```sh
tachyk cert init --out /var/lib/tachyk/pki
tachyk serve --data-dir /var/lib/tachyk --k8s-http 127.0.0.1:6443 --scheduler --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt
sudo tachyk agent --node node-1 --addr 127.0.0.1:7443 --runtime oci --work-dir /var/lib/tachyk/work --tls-ca /var/lib/tachyk/pki/ca.crt --tls-cert /var/lib/tachyk/pki/admin.crt --tls-key /var/lib/tachyk/pki/admin.key
kubectl --server https://127.0.0.1:6443 --certificate-authority /var/lib/tachyk/pki/ca.crt --client-certificate /var/lib/tachyk/pki/admin.crt --client-key /var/lib/tachyk/pki/admin.key get pods
```

`tachyk dev` and rootless `tachyk agent` run unprivileged (mapping `/etc/subuid` and `/etc/subgid` ranges via `newuidmap`/`newgidmap` when available so multi-UID OCI images run without root). Isolated per-pod Linux network namespaces (`tachyk-br0`), cgroups v2, and host ClusterIP Service NAT require Linux with `crun` and root privileges (`sudo`).

Apply manifests and pull images on the mutual TLS server above:

```sh
export TACHYK_TLS_CA=/var/lib/tachyk/pki/ca.crt
export TACHYK_TLS_CERT=/var/lib/tachyk/pki/admin.crt
export TACHYK_TLS_KEY=/var/lib/tachyk/pki/admin.key
tachyk apply -f deploy.yaml
tachyk image pull docker.io/library/nginx:1.27
unset TACHYK_TLS_CA TACHYK_TLS_CERT TACHYK_TLS_KEY
```

3-node Raft cluster:

```sh
tachyk serve --node-id 1 --raft-addr 10.0.0.1:7400 --peers 1=10.0.0.1:7400,2=10.0.0.2:7400,3=10.0.0.3:7400 --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt
tachyk serve --node-id 2 --raft-addr 10.0.0.2:7400 --peers 1=10.0.0.1:7400,2=10.0.0.2:7400,3=10.0.0.3:7400 --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt
tachyk serve --node-id 3 --raft-addr 10.0.0.3:7400 --peers 1=10.0.0.1:7400,2=10.0.0.2:7400,3=10.0.0.3:7400 --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt
```

Multi-member Raft clusters require mutual TLS on peer connections. Deploy certificates from the same CA to every server and add `--tls-cert`, `--tls-key`, and `--tls-client-ca` to each server. Each certificate must include `localhost` in its SAN and allow server and client authentication; see [Raft peer transport security](docs/raft-ha.md#5-cli-flags--subcommands).

Add `--failure-domain <domain>` to each server and joining node to record its zone.
See [failure domains and voter placement](docs/raft-ha.md#7-failure-domains-and-voter-placement).

Deploy with Terraform or OpenTofu:

[tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk) provides modules for 18 targets across public clouds, private clouds, and bare metal.

## Container Image

Each push to `main` and each release tag publishes a container image to the GitHub Container Registry:

```sh
docker pull ghcr.io/tachyk/tachyk:main
docker run --rm ghcr.io/tachyk/tachyk:main --help
```

The image uses a distroless runtime and runs as the non-root user `tachyk`. It contains no shell or package manager.

Images are signed with Cosign keyless OIDC and carry a GitHub SLSA build provenance attestation:

```sh
cosign verify ghcr.io/tachyk/tachyk:main --certificate-identity-regexp='https://github.com/tachyk/tachyk/.github/workflows/container.yml@refs/(heads/main|tags/.*)' --certificate-oidc-issuer='https://token.actions.githubusercontent.com'
gh attestation verify oci://ghcr.io/tachyk/tachyk:main --repo tachyk/tachyk
```

## Fuzzing

`fuzz/` contains `cargo-fuzz` targets for Kubernetes YAML parsing, WAL and snapshot decoding, and quantity parsing. ClusterFuzzLite builds and runs them on every push to `main`, on a daily schedule, and on pull requests that change the fuzzing setup. See [Defensive Security CI](docs/defensive-security-ci.md). To run a target locally:

```sh
cargo +nightly fuzz run parse_k8s_yaml
```

## Verifying Release Signatures

Starting with `v0.4.0`, the release pipeline signs every release file with Sigstore Cosign using keyless GitHub Actions OIDC and fails if any file has no signature: each release tarball, `SHA256SUMS`, `SHA256SUMS-darwin`, the SPDX SBOM (`tachyk-<tag>-sbom.spdx.json`), the CycloneDX SBOM, and the SLSA provenance file (`tachyk-<version>.intoto.jsonl`). Each signed file ships with a `<file>.sigstore.json` bundle, and release files also carry GitHub SLSA build provenance attestations.

The earlier releases `v0.1.0`, `v0.2.1`, and `v0.3.0` are signed retroactively by the manual `.github/workflows/sign-existing-releases.yml` workflow, which only adds new assets and never replaces published files. It adds a Cosign bundle (`<file>.sigstore.json`) for every release file that did not have one, plus an `.intoto.jsonl` SLSA provenance file (`tachyk-<version>.intoto.jsonl`) and its bundle. That provenance file records the SHA-256 digests of the assets exactly as published, checked against the published `SHA256SUMS`; it was generated after publication and does not claim that the workflow rebuilt the binaries. Bundles created by the retroactive workflow carry the certificate identity `https://github.com/tachyk/tachyk/.github/workflows/sign-existing-releases.yml@refs/heads/main`, while bundles created by the original `v0.3.0` release run carry the `release.yml` identity used below.

Verify the Cosign signature (replace `<tag>`, for example `v0.3.0`):

```sh
cosign verify-blob --bundle tachyk-<tag>-linux-x86_64.tar.gz.sigstore.json --certificate-identity-regexp='https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/.*' --certificate-oidc-issuer='https://token.actions.githubusercontent.com' tachyk-<tag>-linux-x86_64.tar.gz
```

Verify the SLSA build provenance:

```sh
gh attestation verify tachyk-<tag>-linux-x86_64.tar.gz --repo tachyk/tachyk
```

Verify checksums (run `cosign verify-blob` on `SHA256SUMS` first so the checksum list itself is trusted):

```sh
sha256sum -c SHA256SUMS
```

A release artifact that fails any of these checks did not come from the official tachyk release pipeline. Do not run it, and report it as described in SECURITY.md.


On `main` and in releases built from it, verify a release artifact offline without
`cosign` (download the artifact, `SHA256SUMS`, `SHA256SUMS.sigstore.json`,
`tachyk-0.5.1.intoto.jsonl`, and `tachyk-0.5.1.intoto.jsonl.sigstore.json` first):

```sh
tachyk verify tachyk-v0.5.1-linux-x86_64.tar.gz \
  --checksums SHA256SUMS \
  --provenance tachyk-0.5.1.intoto.jsonl
```

Every six hours, the [Rekor transparency monitor](docs/security/rekor-monitor.md) audits the public Rekor log for signatures made by tachyk signing identities and publishes its report with the workflow run.

## Building

```sh
cargo build --release
./target/release/tachyk --version
```

Requires Rust stable (edition 2024). The WAL uses `pwrite` + `fdatasync` by
default. The optional `io_uring` backend requires Linux ≥ 5.10 and
`--enable-io-uring`; older kernels fall back to `pwrite` + `fdatasync`.

Repository checks are collected in the `xtask` crate:

```sh
cargo xtask check       # fmt, clippy, tests, and repository checks
cargo xtask hygiene     # scan tracked files and git history
cargo xtask docs-check  # documentation, release, conformance, and CLI drift gate
cargo xtask docs-cli    # regenerate the CLI command reference
cargo xtask dco --range origin/main..HEAD  # verify commit sign-offs
cargo xtask changelog --check  # validate changelog fragments
```

The repository's Linux CI workflows run on self-hosted Hetzner runners: trusted jobs use the persistent pool, and pull request jobs use disposable per-job VMs. The only GitHub-hosted job is the macOS release build. See [CI/CD Runner Isolation](SECURITY.md#cicd-runner-isolation).

## Documentation

- [Short-Lived Credentials and Join Tokens](docs/security/short-lived-credentials.md) — automatic serving certificate renewal, certificate presets, and single-use 24h join tokens
- [Secure Product Defaults](docs/security/secure-defaults.md) — default-on Pod Security `restricted`, Seccomp `RuntimeDefault`, user namespaces (`hostUsers: false`), and rotating audit log
- [Runner Egress Controls](docs/security/runner-egress.md) — StepSecurity harden-runner allowlists and self-hosted runner nftables egress policy
- [Reproducible Builds](docs/security/reproducible-builds.md) — deterministic build flags, dual-builder SHA-256 verification, and SLSA Level 3 progress
- [Optional KMS v2 Providers](docs/security/kms-providers.md) — HashiCorp Vault Transit (`kms-vault`) and PKCS#11/HSM (`kms-pkcs11`) envelope encryption providers
- [Security Posture Check (`tachyk doctor --security`)](docs/security/doctor-security.md) — automated cluster audit against tachyk secure-default rules with severity ratings

### Get started

- Install tachyk and verify the download: [Installation](docs/installation.md) (Homebrew, Debian and RPM packages, Nix, and the Cosign-verified install script), or boot the [tachyk OS read-only UKI appliance](appliance/README.md).
- Try tachyk without installing it: [Browser Playground](docs/playground.md).
- Start a local cluster and use it in CI: [Local Development and CI](docs/local-dev.md).
- Provision a cluster with [Terraform and OpenTofu modules](https://github.com/tachyk/terraform-null-tachyk), or follow the guides for [OpenStack](docs/openstack.md) and [Cozystack](docs/cozystack.md).
- Deploy applications with GitOps and Helm: [Argo CD, Flux, and Helm](docs/gitops.md) and the [Helm Compatibility Matrix](docs/helm-compatibility.md).
- Generate version-pinned GitOps repositories for a fleet: [Versioned Platform Packages](docs/platform-packages.md) and [live Argo CD and Flux recordings](docs/evidence/platform-packages-gitops/README.md) (`tachyk platform init|validate|catalog|render|diff|upgrade` for Argo CD and Flux).

### Operate

- Run containers and choose an image store: [Node Agent and Runtime](docs/node-agent.md).
- Configure startup, liveness, and readiness probes, including opt-in HTTPS certificate verification: [Container Probes](docs/probes.md).
- Set up a highly available control plane: [Raft High Availability](docs/raft-ha.md).
- Control workload placement and use GPUs: [Scheduler](docs/scheduler.md) and [NVIDIA GPU Scheduling](docs/gpu.md).
- Scale workloads and nodes automatically: [Autoscaling](docs/autoscaling.md).
- Store persistent data and take volume snapshots: [Storage](docs/storage.md).
- Configure cluster networking and expose applications: [Networking](docs/networking.md) and [Gateway API and ACME TLS](docs/gateway-api-acme.md).
- Mirror container images or run air-gapped: [OCI Registry Mirror and Air-Gap Image Bundles](docs/registry-mirror.md).
- Monitor the cluster and diagnose problems: [Observability](docs/observability.md), [Grafana dashboards](dashboards/README.md), and [Diagnostics](docs/diagnostics.md).
- Maintain internal development dashboards for the overview, CI runners, code, security, releases, costs, service uptime, and CRM analytics: [Engineering and CI dashboards](docs/observability.md#engineering-and-ci-dashboards).
- Detect and repair unhealthy nodes automatically: [Node Health and Remediation](docs/node-health-remediation.md).
- Upgrade or roll back a running cluster: [Zero-Downtime Rolling Upgrades](docs/upgrades.md), [Maintenance Windows](docs/upgrades.md#maintenance-windows-and-opt-in-automatic-upgrades), and [Store Migrations](docs/migrations.md).
- Back up and restore cluster state: [Encrypted S3 Backup and Disaster Recovery](docs/backup-restore.md), [Named Snapshots and Rollback](docs/rollback.md), and [Multi-Cluster DR Federation](docs/dr-federation.md).
- Tune the host for performance: [Linux Kernel Tuning](docs/kernel-tuning.md). See also the [io_uring benchmark record](docs/evidence/io-uring-benchmark.md) and the [before-and-after benchmark of #186 and #193](docs/evidence/pr-186-193-benchmark.md).

### Secure

- Harden the Linux host and enable the peer-restricted nftables host firewall: [Linux Kernel Security Hardening](docs/kernel-security.md). `io_uring` is off by default; opt in with `--enable-io-uring`. Enable the firewall with `tachyk serve --host-firewall`.
- Configure the Kubernetes API with TLS and authentication: [Security and Kubernetes Compatibility](docs/security-and-compat.md).
- Connect single sign-on and map users to roles: [OIDC and RBAC](docs/oidc-sso.md).
- Isolate teams and tenants: [Cells](docs/cells.md) and [Multi-Tenancy](docs/multi-tenancy.md).
- Isolate CI and release runners: [CI Runners and Isolation](docs/ci-runners.md).
- Verify node container image signatures (breaking default for v0.6.0 for `ghcr.io/tachyk/*`): [Image signature policy](docs/image-signature-policy.md).
- Encrypt secrets and rotate encryption keys: [Secrets Encryption at Rest](docs/secrets-encryption.md).
- Encrypt traffic between workloads: [Pod-to-Pod mTLS and SPIFFE](docs/spiffe-mtls.md), or use [Linux Kernel TLS Offload](docs/ktls-offload.md).
- Send audit logs to a SIEM: [SIEM Audit Log Streaming](docs/audit-streaming.md).
- Check public transparency log entries for tachyk signing identities: [Rekor Transparency Monitor](docs/security/rekor-monitor.md).
- Verify release signatures and report a vulnerability: [Security Policy](SECURITY.md).

### Extend

- Integrate with OpenStack control planes: [OpenStack Nova and Keystone](docs/openstack.md#9-native-nova-and-keystone-integration).
- Build on the network and storage interfaces: [Networking](docs/networking.md), [Storage](docs/storage.md), and [Binary API Protocol](docs/api-protocol.md).
- Contribute changes: [Contributing](CONTRIBUTING.md), [Defensive Security CI](docs/defensive-security-ci.md), [Terraform and OpenTofu Module Sync](docs/terraform-sync.md), and the [Documentation Update Matrix](docs/maintenance/docs-update-matrix.md).

### Reference

- Look up a command or flag: [CLI Command Reference](docs/cli.md).
- Understand the design: [Architecture](docs/architecture.md), [Store and WAL](docs/store-and-wal.md), and [Binary API Protocol](docs/api-protocol.md).
- Check Kubernetes compatibility: [Kubernetes 1.38 API Conformance](docs/conformance.md).
- See planned work and past changes: [Roadmap](ROADMAP.md) and [Changelog](CHANGELOG.md).
- Read the license and trademark terms: [Licensing](LICENSING.md) and [Trademark Policy](TRADEMARKS.md).

## Community

Prebuilt binaries, `.deb` and `.rpm` packages, and `install.sh` are published on [GitHub Releases](https://github.com/tachyk/tachyk/releases).
See [Installation](docs/installation.md) for Homebrew, distribution packages, Nix, and Cosign verification.

- Report bugs and request enhancements on [GitHub Issues](https://github.com/tachyk/tachyk/issues).
- To contribute code or docs, read [CONTRIBUTING.md](CONTRIBUTING.md) and open a pull request. Sign off each commit with `git commit -s` under the [Developer Certificate of Origin](https://developercertificate.org); no contributor license agreement (CLA) is required.
- Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not open a public issue for them.
- General questions: maintainers@tachyk.dev.

## License

The tachyk core in this repository is licensed under the [Apache License, Version 2.0](LICENSE), and will remain under Apache-2.0. The core never requires a license key.

tachyk Enterprise Edition is a separate, proprietary commercial product. See [Licensing](LICENSING.md) for a list of its features and the [Enterprise Addendum](LICENSE-ENTERPRISE.md) for its terms. [Platform package editions](docs/platform-packages.md#editions) describes which platform package features belong to the Apache-2.0 core and which the Enterprise Edition adds.

The tachyk™ name and logo are trademarks of Johann Helbling. See the [Trademark Policy](TRADEMARKS.md) for permitted use.

## Conformance reporting

Results of the official Kubernetes v1.38.0 conformance suite (467 `[Conformance]`
specs), run with `hydrophone` and `registry.k8s.io/conformance:v1.38.0` on
multi-node clusters:

| Date (UTC) | Cluster | Result |
| --- | --- | --- |
| 2026-12-25 23:08 to 2026-12-26 00:30 | 3-node Scaleway `DEV1-L`, tachyk v0.4.0 | **467 / 467 passed**, 0 failed |
| 2026-12-28 09:13 to 11:03 | 3-node Hetzner Cloud | **394 / 467 passed**, 73 failed |
| 2026-12-29 19:59 to 21:39 | 3-node Hetzner Cloud, commit `79d6b15` | **463 / 467 passed**, 4 failed |
| 2026-12-29 23:27 to 2026-12-30 01:05 | 3-node Hetzner Cloud, commit `96a3d5c` | **465 / 467 passed**, 2 failed |
| 2026-12-30 02:00 to 03:57 | 3-node Hetzner Cloud, commit `22bca72` | **461 / 467 passed**, 6 failed |
| 2026-12-30 10:18 to 11:41 | 3-node Hetzner Cloud, main commit `53362dc`, not a release | **467 / 467 passed**, 0 failed |

The 30 December 2026 run on main commit `53362dc` is the latest complete run on record: 467 / 467 passed. The tested binary SHA-256 is `ad892d8301c417ba80f08df5ab9267827472feb84a9dba4b4c3695278d24606e`. This run is on main, not a release, and it is not CNCF-certified. These results are separate from the
58/58 live API checks documented in [conformance](docs/conformance.md), which
also lists the recorded runs and the machine-readable [conformance history](docs/conformance-history.json). A scheduled workflow reruns the full suite nightly on `main` and on release tags, proposes a documentation pull request when the result changes, and tracks failures in a GitHub issue, while pull requests touching runtime, volume, or networking code run an unprivileged conformance subset on ephemeral runners ([automated conformance history](docs/conformance.md#automated-conformance-history)). Passing conformance specs is not CNCF certification.
