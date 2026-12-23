# Service Discovery, DNS, Policy, Gateway API & eBPF Dataplane (`tachyk-net`)

## 1. Overview & Target Metrics

`tachyk-net` provides event-driven service discovery, an in-memory RFC 1035 UDP DNS server, an L4 TCP proxy, an eBPF `SOCKMAP`/`SK_MSG` zero-copy dataplane with userspace fallback, a Kubernetes `NetworkPolicy` rule engine, a Gateway API weighted HTTP router, and CNI/IPAM pod network plumbing.

- **Target latency:**
  - In-memory UDP DNS: p50 < 100 µs, p99 < 250 µs
  - Service endpoint convergence (`Pod Running -> Watch -> EndpointRegistry & DNS`): p50 < 1 ms, p99 < 5 ms
  - L4 service proxy RPC: p50 < 200 µs over loopback
- **Memory budget:** Steady-state `tachyk net` process `VmRSS` < 35 MiB.

## 2. Event-Driven Service Discovery (`registry.rs`, `model.rs`)

- `Service` objects under `services/<namespace>/<name>` carry `cluster_ip: Ipv4Addr`, `port: u16`, `target_port: u16`, `selector: BTreeMap<String, String>`, and `lb_policy: RoundRobin | LeastConn`.
- `EndpointRegistry` maintains an atomically swappable `Arc<RegistrySnapshot>` behind `parking_lot::RwLock`; hot-path DNS and proxy reads clone only the `Arc` (O(1), zero allocations).
- Per-service `RoundRobin` and per-endpoint `LeastConn` counters are 64-byte cache-line aligned to prevent false sharing.
- Two dedicated `Watch` streams on `services/` and `pods/` converge active endpoints only for pods in `PodPhase::Running` with a valid `pod_ip` matching all selector labels, with automatic full `ListPrefix` resync on `WatchError::Lagged` or reconnect.

## 3. In-Memory UDP DNS (`dns.rs`)

- Dependency-free, strictly bounds-checked RFC 1035 wire parser and encoder (malformed/truncated packets return `FORMERR` without panicking).
- Resolves `<service>.<namespace>.svc.cluster.local`, `<service>.<namespace>.svc.tachyk.local`, `<service>.<namespace>.svc`, `<service>.<namespace>`, and `<service>` (implicit `default` namespace).
- Directly synchronized with the Kubernetes HTTP shim (`tachyk-compat`) Service `ClusterIP`/`NodePort` allocator and `Endpoints` / `discovery.k8s.io/v1` `EndpointSlice` auto-sync controller.
- Supports `A` (ClusterIP, or all active pod IPs for headless `0.0.0.0` services) and `SRV` records over multi-listener `SO_REUSEPORT` UDP sockets.

## 4. L4 Proxy & eBPF `SOCKMAP` / `SK_MSG` Dataplane (`proxy.rs`, `sockmap.rs`, `probe.rs`)

- **Capability probing (`NetCapabilities::probe`):** Checks `CAP_BPF` / `CAP_NET_ADMIN`, `SYS_bpf`, `SO_REUSEPORT`, `TCP_QUICKACK`, and Linux `splice(2)` non-fatally at startup.
- **eBPF `SOCKMAP` / `SK_MSG` (`SockmapDataplane`):**
  - Registers pod-to-pod socket tuples (`SockKey`) with per-tuple `SockPolicy` (`Redirect { peer }`, `UserspaceFallback`, or `Drop`).
  - When `CAP_BPF` and `SYS_bpf` are available, `SockmapMode::EbpfSockhash` builds and attaches an `SK_MSG` redirect program (`build_sk_msg_redirect_program`) over a `SOCKHASH` map for kernel-level zero-copy socket redirection.
  - On unprivileged hosts or containers, automatically operates in `SockmapMode::UserspaceFallback` alongside `L4ProxyServer` (multi-listener `SO_REUSEPORT` TCP accept loops, `TCP_NODELAY`, `TCP_QUICKACK`, 512 KiB buffers, lock-free `RoundRobin`/`LeastConn`, backend crash failover).

## 5. `NetworkPolicy` Engine (`policy.rs`)

- Evaluates Kubernetes `networking.k8s.io/v1` `NetworkPolicy` rules (`NetworkPolicyEngine`) for `Ingress` and `Egress` traffic (`PolicyDirection`, `PolicyProtocol` TCP/UDP/SCTP).
- Supports `podSelector` (`matchLabels` and `matchExpressions`), `namespaceSelector`, `ipBlock` CIDR matching with `except` exclusions (`cidr_contains`), port numbers and port ranges (`endPort`), and Kubernetes default-deny semantics when a policy selects a pod.
- Produces `PolicyVerdict` decisions that integrate directly with `SockPolicy` (`Redirect` vs. `Drop`) in `SockmapDataplane`.
- Exposed via `tachyk-compat` discovery and CRUD under `/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies`.

## 6. Gateway API Router (`gateway.rs`)

- Implements Kubernetes `gateway.networking.k8s.io/v1` routing semantics in `GatewayRouter` across `GatewayClass`, `Gateway` (`GatewayListener`), and `HttpRoute` (`ParentReference`, `HttpRouteRule`).
- Supports hostname matching, `PathMatchType` (`Exact`, `PathPrefix`, `RegularExpression`), `HttpHeaderMatch`, and weighted backend selection (`HttpBackendRef` weights -> `ResolvedBackend`).
- Exposed via `tachyk-compat` discovery and CRUD under `/apis/gateway.networking.k8s.io/v1/` (`gatewayclasses`, `gateways`, `httproutes`).

## 7. CNI & IPAM (`cni.rs`)

- `IpamAllocator` manages deterministic pod subnet IP allocation and release; `build_bridge_cni_config`, `invoke_cni_plugin`, and `setup_pod_network` interface with standard CNI plugins (`ADD`/`DEL`/`CHECK`).

## 8. CLI Commands & Tests

- `tachyk svc create|get|list|delete|endpoints ...`
- `tachyk net --addr <uds|tcp> --dns-bind <ip:port> --proxy-bind <ip:port> [--proxy-service <ns/name>]`
- `tachyk bench-net --addr <uds|tcp> --dns-addr <ip:port> --proxy-addr <ip:port> ...`
- Verified by unit and E2E tests in `crates/tachyk-net/src/` and `crates/tachyk-net/tests/net_e2e.rs`.
