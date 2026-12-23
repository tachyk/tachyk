# Changelog

All notable changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/).

## [0.1.1] - 2026-12-23

### Added
- Prebuilt macOS release archives (`darwin-aarch64` and `darwin-x86_64`) alongside Linux (`linux-x86_64` and `linux-aarch64`).
- `install.sh` support for macOS (`Darwin`) and `shasum -a 256` verification.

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
