# tachyk

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/tachyk/tachyk/actions/workflows/ci.yml/badge.svg)](https://github.com/tachyk/tachyk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tachyk/tachyk)](https://github.com/tachyk/tachyk/releases)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18816/badge)](https://www.bestpractices.dev/projects/18816)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/tachyk/tachyk/badge)](https://scorecard.dev/viewer/?uri=github.com/tachyk/tachyk)

RAM-first, Kubernetes-compatible container orchestrator in Rust.

A single ~7 MiB static binary (6.7 MiB measured, release + LTO) that contains the
control plane, scheduler, node agent, service networking and Raft replication.
State lives in memory and is made durable by an async group-commit WAL on
`io_uring`. No etcd, no external database.

- Sub-millisecond reads (38 µs p50 over UDS, 8 threads) and 17.8 MiB idle RSS
- Group-commit WAL with `io_uring` (`SQPOLL`, `DEFER_TASKRUN`, `RWF_DONTCACHE`, `RWF_ATOMIC`), `fdatasync` barrier per batch, `MADV_HUGEPAGE` staging buffers, and S3-compatible PITR backups
- 3-node Raft HA with quorum-lease reads, sub-second leader failover, and dynamic `tachyk join` / `tachyk leave` membership changes
- Kubernetes 1.38 HTTP/1.1 + HTTP/2 shim: core/`apps/v1`/`batch/v1` resources, dynamic CRDs (`apiextensions.k8s.io/v1`), Server-Side Apply, `/status`, `/openapi/v2`, admission webhooks + in-process Rust CEL, and 58/58 live API conformance checks passing
- OCI runtime support (`crun`, `runc`) with standard volumes, CSI lifecycle, `initContainers`, probes, `logs`/`exec`/`port-forward`, `NetworkPolicy`, Gateway API, and eBPF `SOCKMAP` dataplane
- Advanced scheduler constraints: node/pod affinities, `PreferNoSchedule` taints, topology spread, and GPU resource accounting (`nvidia.com/gpu`, `amd.com/gpu`)
- mTLS (TLS 1.3 via `aws-lc-rs`) + K8s RBAC, Prometheus `/metrics`, Cosign/SLSA signed releases, and a read-only `tachyk OS` UKI + `composefs` appliance (`appliance/`)

> Status: v0.3.0. APIs and on-disk formats may change before 1.0.

## CLI walkthrough

Real 23-second terminal recording of `tachyk 0.2.0` (`6.3 MB` release binary, Linux x86_64, 8 vCPU, `io_uring` SQPOLL):
binary check, control-plane start (29 ms, 18.4 MiB RSS), durable Kubernetes YAML apply (6.6 ms),
8-thread UDS benchmark (335k reads/s, 81.9k durable writes/s), and `SIGTERM` WAL recovery (215,006 frames in 204 ms).

[![tachyk CLI walkthrough](assets/tachyk-cli-demo.gif)](https://tachyk.dev/#walkthrough)

[Open the interactive, copyable asciinema player on tachyk.dev](https://tachyk.dev/#walkthrough)

## Architecture

```
            kubectl / helm          tachyk CLI           dashboard*
                 │ HTTP/JSON           │ binary proto        │
                 ▼                     ▼                     ▼
          ┌──────────────┐     ┌─────────────────────────────────┐
          │ k8s HTTP shim│────▶│ API server (UDS / TCP / mTLS)   │
          └──────────────┘     │   RBAC · admission · watch      │
                               └───────────────┬─────────────────┘
                                               │
                 ┌─────────────────────────────┼─────────────────────┐
                 ▼                             ▼                     ▼
        ┌─────────────────┐          ┌──────────────────┐   ┌────────────────┐
        │ in-memory store │◀────────▶│ Raft (3/5 nodes) │   │   scheduler    │
        │  MVCC, watches  │          │  lease reads     │   └───────┬────────┘
        └────────┬────────┘          └──────────────────┘           │
                 ▼                                                  ▼
        ┌─────────────────┐                               ┌──────────────────┐
        │ group-commit WAL│                               │ node agent       │
        │ io_uring SQPOLL │                               │ crun/runc · netns│
        │ + snapshots     │                               │ OCI image pull   │
        └─────────────────┘                               └──────────────────┘
                                                          * enterprise module
```

Workspace crates: `tachyk-wal`, `tachyk-store`, `tachyk-api`, `tachyk-raft`,
`tachyk-scheduler`, `tachyk-agent`, `tachyk-net`, `tachyk-security`,
`tachyk-compat`, `tachyk-cli`.

## Benchmarks

Measured 2026-12-23 on a Scaleway `GP1-S` instance (`fr-par-1`):
AMD EPYC (7402P), 8 dedicated vCPU, 31 GiB RAM, no swap, Ubuntu 24.04 LTS,
Linux 6.8.0, 279 GiB local virtio volume (ext4). `fio` 4K write +
`fsync=1` at QD1: 98 IOPS, p99 18.74 ms. All systems ran on the same
instance and volume: `tachyk 0.1.0`, `etcd v3.7.5`, and
`kube-apiserver v1.38.0` backed by local `etcd v3.7.5`.
8 client threads, 256 B values.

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

## Quickstart

```sh
curl -fsSL https://raw.githubusercontent.com/tachyk/tachyk/main/install.sh | sh
```

Single node:

```sh
tachyk serve --data-dir /var/lib/tachyk
```

With the Kubernetes HTTP shim, so `kubectl` and Helm work unchanged:

```sh
tachyk serve --data-dir /var/lib/tachyk --k8s-http 127.0.0.1:6443
kubectl --server http://127.0.0.1:6443 get pods
```

Apply manifests and pull images:

```sh
tachyk apply -f deploy.yaml
tachyk image pull docker.io/library/nginx:1.27
```

3-node Raft cluster:

```sh
tachyk serve --node-id 1 --raft-addr 10.0.0.1:7400 --peers 1=10.0.0.1:7400,2=10.0.0.2:7400,3=10.0.0.3:7400
tachyk serve --node-id 2 --raft-addr 10.0.0.2:7400 --peers 1=10.0.0.1:7400,2=10.0.0.2:7400,3=10.0.0.3:7400
tachyk serve --node-id 3 --raft-addr 10.0.0.3:7400 --peers 1=10.0.0.1:7400,2=10.0.0.2:7400,3=10.0.0.3:7400
```

Dashboard (enterprise):

```sh
tachyk license verify /etc/tachyk/license.json
tachyk serve --dashboard 127.0.0.1:8080
```

## Container Image

Each push to `main` and each release tag publishes a container image to the GitHub Container Registry:

```sh
docker pull ghcr.io/tachyk/tachyk:main
docker run --rm ghcr.io/tachyk/tachyk:main --help
```

Images are signed with Cosign keyless OIDC and carry a GitHub SLSA build provenance attestation:

```sh
cosign verify ghcr.io/tachyk/tachyk:main --certificate-identity-regexp='https://github.com/tachyk/tachyk/.github/workflows/container.yml@refs/(heads/main|tags/.*)' --certificate-oidc-issuer='https://token.actions.githubusercontent.com'
gh attestation verify oci://ghcr.io/tachyk/tachyk:main --repo tachyk/tachyk
```

## Fuzzing

`fuzz/` contains `cargo-fuzz` targets for Kubernetes YAML parsing, WAL and snapshot decoding, and quantity parsing. ClusterFuzzLite builds and runs them on every pull request and on a daily schedule. To run a target locally:

```sh
cargo +nightly fuzz run parse_k8s_yaml
```

## Verifying Release Signatures

Every release tarball, `SHA256SUMS`, `SHA256SUMS-darwin`, the SPDX SBOM (`tachyk-<tag>-sbom.spdx.json`), the CycloneDX SBOM, and the SLSA provenance file (`tachyk-<version>.intoto.jsonl`) is signed with Sigstore Cosign using keyless GitHub Actions OIDC. Each file ships with a `<file>.sigstore.json` bundle. Tarballs and checksum files also carry GitHub SLSA build provenance attestations.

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


## Building

```sh
cargo build --release
./target/release/tachyk --version
```

Requires Rust stable (edition 2024) and Linux ≥ 5.10 for `io_uring`;
older kernels fall back to `pwrite` + `fdatasync`.

## Documentation

- [Kubernetes 1.38 API Conformance](docs/conformance.md) (58/58 live HTTP/1.1 + HTTP/2 API checks, `hydrophone` runner instructions)
- [Store and WAL](docs/store-and-wal.md)
- [Raft High Availability](docs/raft-ha.md)
- [Scheduler](docs/scheduler.md)
- [Networking](docs/networking.md)
- [Node Agent and Runtime](docs/node-agent.md)
- [Security and Kubernetes Compatibility](docs/security-and-compat.md)
- [Linux Kernel Tuning](docs/kernel-tuning.md)
- [Binary API Protocol](docs/api-protocol.md)
- [tachyk OS Read-Only UKI Appliance](appliance/README.md)

## Community

Prebuilt binaries and `install.sh` are published on [GitHub Releases](https://github.com/tachyk/tachyk/releases);
the install command is in the [Quickstart](#quickstart) above.

- Report bugs and request enhancements on [GitHub Issues](https://github.com/tachyk/tachyk/issues).
- To contribute code or docs, read [CONTRIBUTING.md](CONTRIBUTING.md) and open a pull request.
- Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not open a public issue for them.
- General questions: maintainers@tachyk.dev.

## License

The core is licensed under the [Apache License, Version 2.0](LICENSE).

Optional `tachyk-enterprise` modules (multi-cluster federation, tamper-evident
audit log, live dashboard, commercial SLA) are distributed separately under the
[Enterprise Addendum](LICENSE-ENTERPRISE.md). The core never requires a license key.
