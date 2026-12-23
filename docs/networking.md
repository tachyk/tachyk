# Module Spec: Service Discovery, In-Memory DNS & Lean L4 Pod Networking (`tachyk-net`)

## 1. Goal & Target Metrics
- **Scope:** Event-driven service discovery (`Service` -> `EndpointTable`), a fast dependency-free in-memory UDP DNS server (RFC 1035) and a portable L4 TCP service proxy / load balancer with kernel capability probing (eBPF/netfilter vs. rootless userspace fallback).
- **Target latency (p50 / p99):**
  - In-memory DNS (UDP): p50 < 100 µs, p99 < 250 µs.
  - Service endpoint convergence (`Pod Running Put -> Watch -> EndpointTable & DNS visible`): p50 < 1 ms, p99 < 5 ms.
  - L4 service proxy RPC: p50 < 200 µs over loopback.
- **Target throughput:**
  - In-memory DNS: > 50,000 QPS (8T UDP, `SO_REUSEPORT`).
  - L4 proxy streaming: > 500 MiB/s over loopback.
- **Memory budget (RAM):** `tachyk net` process steady-state `VmRSS` < 35 MiB.

## 2. Hot Path (In-Memory & Lock-Free Reads)
- **Data structures & memory layout:**
  - `Service` is stored under `services/<namespace>/<name>` with a compact binary codec (`cluster_ip: Ipv4Addr`, `port: u16`, `target_port: u16`, `selector: BTreeMap<String, String>`, `lb_policy: RoundRobin | LeastConn`).
  - `EndpointRegistry` holds an atomically swappable snapshot `Arc<RegistrySnapshot>` behind a `parking_lot::RwLock`. Reads on the DNS and proxy hot path only clone the `Arc` (O(1), 0 allocations on the data path).
  - Each `ServiceEndpoints` entry has a 64-byte cache-line-aligned `AlignedAtomicUsize` counter for `RoundRobin` and per-endpoint `AlignedAtomicUsize` counters for `LeastConn` (avoids false sharing across CPU cores).
- **Event-driven watch convergence (no polling):**
  - Two dedicated `Watch` streams on `services/` and `pods/` (subscribed before the initial `ListPrefix`) update in-memory state on every `Put`/`Delete`.
  - Only pods in `PodPhase::Running` with a valid `pod_ip` and a matching `selector` (all `selector` labels match `pod.labels`) become active endpoints.
  - On `WatchError::Lagged` or a dropped connection: immediate reconnect + full `ListPrefix` resync (no endpoint drift).

## 3. In-Memory DNS (UDP, RFC 1035)
- Dependency-free RFC 1035 wire parser & encoder (strictly bounds-checked, 0 panics on malformed/truncated packets -> `FORMERR`).
- Resolution rules:
  - `<service>.<namespace>.svc.tachyk.local`
  - `<service>.<namespace>`
  - `<service>` (implicit namespace `default`)
- Record types:
  - `A` (type 1): returns `cluster_ip` (or all active pod IPs for a headless service `0.0.0.0`).
  - `SRV` (type 33): returns port + target hostname (`<service>.<namespace>.svc.tachyk.local`).
  - Unknown services -> `NXDOMAIN`; other QTYPEs on an existing service -> `NOERROR` (0 answers).
- Multi-listener `SO_REUSEPORT` UDP sockets for linear multi-core scaling.

## 4. Lean L4 Proxy & Portable Kernel Capability Probing
- `NetCapabilities::probe()` checks at startup, non-fatal:
  - `CAP_BPF` / `CAP_NET_ADMIN` (from `/proc/self/status` `CapEff`)
  - `bpf()` syscall availability (`SYS_bpf`, degrades on `EPERM`/`ENOSYS`)
  - `SO_REUSEPORT` (TCP & UDP), `TCP_QUICKACK`, Linux `splice(2)` availability
- **Graceful fallback (rootless / container):**
  - On unprivileged hosts `tachyk net` drops to the `userspace-l4` data path: multi-listener `SO_REUSEPORT` TCP accept loops, `TCP_NODELAY`, `TCP_QUICKACK`, 512 KiB socket buffers, lock-free endpoint selection (`RoundRobin` / `LeastConn`), backend crash failover at connect time and `copy_bidirectional`.

## 5. Interfaces & CLI (`tachyk`)
- **New crate `crates/tachyk-net`:** `model`, `probe`, `registry`, `dns`, `proxy`.
- **CLI commands:**
  - `tachyk svc create|get|list|delete|endpoints ...`
  - `tachyk net --addr <uds|tcp> --dns-bind <ip:port> --proxy-bind <ip:port> [--proxy-service <ns/name>]`
  - `tachyk bench-net --addr <uds|tcp> --dns-addr <ip:port> --proxy-addr <ip:port> ...`
  - `tachyk pod create ... [--label K=V]... [--pod-ip <ip>] [--pod-port <port>]`

## 6. Tests & Acceptance Criteria
- **E2E & hardening tests (`crates/tachyk-net/tests/net_e2e.rs`):**
  1. Label selector matching & sub-millisecond endpoint convergence (`Pending -> Running -> Failed/Deleted`).
  2. Live UDP DNS (`A`, `SRV`, `NXDOMAIN`, malformed packet resilience, concurrent burst).
  3. Live L4 TCP proxy across several real backends: `RoundRobin` & `LeastConn`, backend crash failover, clean shutdown (0 leaked sockets/tasks).
  4. Watch lag resync recovery without endpoint drift.
  5. Kernel capability probe without panics under unprivileged rights.
- **Required checks:** `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace` (100% passing), `ps aux` (0 leftover processes).
- **Benchmark:** Real release-build measurements (DNS 1T/8T QPS & latency, endpoint convergence over 1,000 updates, L4 proxy RPC + streaming MiB/s, `VmRSS`) in `./benchmarks/2026-12-23-networking.md`.
