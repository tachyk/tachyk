# Changelog

All notable changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/).

## [Unreleased]

### Added
- Zero-copy watch fan-out (`Arc<Bytes>`), `resourceVersion` resume replay without duplicates, `allowWatchBookmarks=true` K8s `BOOKMARK` frames, and HTTP/2 (`h2c` and TLS ALPN `h2`) multiplexing in the Kubernetes HTTP shim (`tachyk-compat`).
- `tachyk-security` AuthN (Bearer tokens, mTLS client CN, optional `X-Remote-User`) and K8s RBAC enforcement in the HTTP shim with standard `401 Unauthorized` and `403 Forbidden` Status responses, plus `--k8s-token` wiring in `tachyk serve`.
- Native Prometheus OpenMetrics `GET /metrics` endpoint in the Kubernetes HTTP shim exposing request counters, request duration summaries, watch stream/event gauges, store revision/key gauges, and WAL byte totals.
- Shared read-only rootfs template preparation and Linux `overlayfs` mount builder in `tachyk-agent`.

### Changed
- Switched `rustls` and `tokio-rustls` crypto provider from `ring` to `aws-lc-rs` across the workspace.
- Switched all 64 store shards in `tachyk-store` to `hashbrown` (`foldhash`) with a segmented prefix index and prefix-routed watch registry.
- Added `io_uring` `WriteFixed`, `RWF_DSYNC`, and sector-aligned `O_DIRECT` write support (with automatic buffered fallback) in `tachyk-wal`.
- Added pipelined parallel `AppendEntries` replication and monotonic leader-lease linearizable reads in `tachyk-raft`.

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
