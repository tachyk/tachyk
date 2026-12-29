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

## 3. CoreDNS / Kubernetes DNS 1.1.0 Compatible In-Memory DNS (`dns.rs`, `dns_config.rs`)

- Dependency-free, strictly bounds-checked RFC 1035 / RFC 6891 (EDNS0) UDP + TCP wire parser and encoder (malformed/truncated packets return `FORMERR` without panicking; unsupported EDNS versions return `BADVERS`).
- **Full Kubernetes DNS 1.1.0 specification parity:**
  - `dns-version.cluster.local` `TXT` record (`"1.1.0"`).
  - Authoritative `SOA` and `NS` records for `cluster.local` (and `tachyk.local`), `ns.dns.cluster.local` `A`/`AAAA`, and RFC 2308 negative `SOA` authority sections on authoritative `NXDOMAIN` and `NODATA`.
  - Dual-stack `A` and `AAAA` resolution for ClusterIP Services, Headless Services, `EndpointSlice`s, Pods (`<a-b-c-d>.<ns>.pod.cluster.local` and dashed IPv6 `<ipv6>.<ns>.pod.cluster.local`), and `<hostname>.<subdomain>` pod records, with RFC 4074 `NOERROR` empty answers when a name exists for another RR type.
  - `SRV` (`_<port>._<proto>.<svc>.<ns>.svc.cluster.local`), reverse `PTR` (`in-addr.arpa` and `ip6.arpa`), and `ExternalName` `CNAME` chaining (internal and upstream).
- **EDNS0 & UDP/TCP truncation:** Negotiates client EDNS0 UDP payload size (512–4096 bytes) and sets `TC=1` cleanly at RR boundaries when UDP responses exceed the limit so clients retry over TCP (serving full responses up to 64 KiB).
- **Hot-reloaded ConfigMap configuration:** Watches `kube-system/tachyk-dns` and `kube-system/coredns` ConfigMaps in real time (supporting `stubDomains`, `upstreamNameservers`, `hosts`, and CoreDNS `Corefile` syntax) with longest-suffix stub-domain routing and static host overrides.
- **Multi-upstream failover & bounded LRU+TTL cache:** Discovers all nameservers from host `/etc/resolv.conf` (overridable via `tachyk net --dns-upstream`), fails over across upstreams on timeout/error/`SERVFAIL`/`REFUSED` with automatic UDP-to-TCP upstream retry on `TC=1`, and caches positive and negative (`NXDOMAIN`/`NODATA`) upstream responses in a 16-shard bounded LRU+TTL cache (`--dns-cache-size`, default `4096`).
- **Prometheus metrics:** Exposes `tachyk_dns_queries_total`, `tachyk_dns_cache_hits_total`, `tachyk_dns_cache_misses_total`, `tachyk_dns_upstream_errors_total`, and `tachyk_dns_truncated_total` on `/metrics`.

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

## 7. Built-in `tachyk-net` vs. Bring-Your-Own-CNI (`--cni=external`)

`tachyk` ships with `tachyk-net` compiled into the single binary as the default pod networking stack (`--cni=builtin`), and supports any CNI 1.0.0 compliant external plugin via `--cni=external`.

### Capability Matrix

| Capability | Built-in `tachyk-net` (`--cni=builtin`, default) | Bring-Your-Own-CNI (`--cni=external`) |
| --- | --- | --- |
| Extra daemon / RAM overhead | None (compiled into `tachyk`) | Managed by chosen CNI DaemonSet |
| Pod IPAM | Built-in `IpamAllocator` per-node `spec.podCIDR` | Delegated to external CNI IPAM (built-in IPAM disabled) |
| Multi-node pod overlay | Built-in VXLAN (`--overlay-mode vxlan`) and WireGuard (`--overlay-mode wireguard`) | Delegated to external CNI (built-in overlay reconciler disabled) |
| Dataplane acceleration | eBPF `SOCKMAP`/`SK_MSG` + `splice(2)` + userspace fallback | Cilium eBPF, Calico eBPF/iptables, Flannel, etc. |
| Service discovery & DNS | Built-in in-memory RFC 1035 UDP/TCP DNS + L4 proxy | Compatible with built-in DNS/proxy or cluster CoreDNS |
| `NetworkPolicy` & Gateway API | Built-in `NetworkPolicyEngine` + `GatewayRouter` | Enforced by external CNI (Calico, Cilium, etc.) |
| BGP peering / top-of-rack routing | Not built in (use `--cni=external`) | Supported via Calico BGP or Cilium BGP Control Plane |
| Multi-interface pods / SR-IOV | Not built in (use `--cni=external`) | Supported via Multus + SR-IOV / Macvlan / IPVlan CNI |
| Flow observability (e.g. Hubble) | Built-in Prometheus `/metrics` (`tachyk_cni_operations_total`, proxy/sockmap counters) | Full plugin-native observability (Cilium Hubble, Calico Whisker, etc.) |

### CLI Flags and Environment Variables

Available on `tachyk agent`, `tachyk join`, and `tachyk serve`:

- `--cni <builtin|external>` (`TACHYK_CNI_MODE`, default `builtin`): selects built-in `tachyk-net` or external CNI 1.0.0 delegation.
- `--cni-conf-dir <path>` (`TACHYK_CNI_CONF_DIR`, default `/etc/cni/net.d`): directory scanned for external CNI network configs.
- `--cni-bin-dir <path>` (`TACHYK_CNI_BIN_DIR`, default `/opt/cni/bin`): directory containing external CNI plugin binaries (`CNI_PATH`).

When `--cni=external` is set on a node:

1. Built-in `IpamAllocator` and the VXLAN/WireGuard overlay reconciler are completely disabled so there is no IPAM, route, or VTEP conflict with Cilium, Calico, Flannel, or Multus.
2. The node is labeled `tachyk.io/cni=external` (instead of `tachyk.io/cni=builtin`).
3. `ExternalCniRunner` discovers the highest-priority valid `.conflist`, `.conf`, or `.json` file in `--cni-conf-dir` in lexicographical filename order (for example `05-cilium.conflist` before `10-calico.conflist` before `99-loopback.conf`), skipping hidden files and non-CNI or malformed JSON files.
4. For chained `.conflist` configs:
   - `ADD` executes plugins in forward order, threading each plugin's `CniResult` as `prevResult` into the next plugin and filtering `runtimeConfig` (`portMappings`, `bandwidth`, `ips`) by each plugin's declared `capabilities`.
   - If a mid-chain plugin fails during `ADD`, `ExternalCniRunner` automatically invokes `DEL` in reverse order for every plugin that already succeeded and propagates structured CNI errors (`code`, `msg`, `details`).
   - `CHECK` executes plugins in forward order with `prevResult` (honoring `disableCheck: true`).
   - `DEL` executes plugins in reverse order and is idempotent.
5. Standard Kubernetes `CNI_ARGS` (`K8S_POD_NAME`, `K8S_POD_NAMESPACE`, `K8S_POD_INFRA_CONTAINER_ID`, `K8S_POD_UID`) and dual-stack IPv4/IPv6 `CniResult` fields (`interfaces`, `ips`, `routes`, `dns`) are supported.
6. All built-in and external CNI operations are counted in Prometheus metric `tachyk_cni_operations_total{mode,command,result}`.

### Example: Running with External CNI (Cilium / Calico / Multus)

```bash
# Control plane
tachyk serve --listen 0.0.0.0:7443 --k8s-http 0.0.0.0:6443 --scheduler --cni=external

# Worker node (uses /etc/cni/net.d and /opt/cni/bin by default)
tachyk join --url 10.0.0.10:7443 --cni=external \
  --cni-conf-dir /etc/cni/net.d \
  --cni-bin-dir /opt/cni/bin
```

### Pod and Overlay MTU

On startup, `tachyk agent` and `tachyk join` with the built-in CNI determine the uplink MTU:

1. The interface set with `--overlay-interface`, if any.
2. Otherwise, the route toward the control plane or the interface holding the node address, falling back to the default route.
3. Once overlay peers are discovered, the routes toward those peers. If peers are reached through uplinks with different MTUs, the smallest resulting MTU is used.

The encapsulation overhead is subtracted from that MTU:

| Overlay | IPv4 underlay | IPv6 underlay |
| --- | ---: | ---: |
| VXLAN | 50 | 70 |
| WireGuard | 60 | 80 |
| none | 0 | 0 |

These overheads follow the Linux kernel: [VXLAN](https://github.com/torvalds/linux/blob/master/include/net/vxlan.h) accounts for the outer IP header, UDP, VXLAN, and the inner Ethernet header, and the [WireGuard driver](https://github.com/torvalds/linux/blob/master/drivers/net/wireguard/device.c) accounts for 32 bytes of WireGuard data header and authentication tag plus UDP and IP headers. The WireGuard driver reserves space for IPv6 by default; tachyk uses the size of the underlay address family actually used.

The result is applied to pod `eth0`, both ends of each pod veth pair, `tachyk-br0`, and `tachyk-vxlan0` or `tachyk-wg0`, including existing pods when the agent restarts. If no uplink can be detected, tachyk assumes 1500 bytes. The agent writes the decision to its log with the prefix `mtu:`.

Overrides, available on `tachyk agent` and `tachyk join`:

- `--pod-mtu <bytes>` (`TACHYK_POD_MTU`): sets the MTU of pod interfaces, veth pairs, and the pod bridge.
- `--overlay-mtu <bytes>` (`TACHYK_OVERLAY_MTU`): sets the MTU of the overlay device. Unless `--pod-mtu` is also set, the pod MTU uses the same value.

Both values must be between 68 and 65535. If an override is too large for the uplink, the agent logs a warning and `tachyk doctor` reports a warning for `network.pod_mtu`. External CNI plugins manage their own MTU.

## 8. Optional Node-to-Node WireGuard Auto-Mesh (`wg_mesh.rs`)

WireGuard auto-mesh builds on the existing WireGuard pod-CIDR overlay (`--overlay-mode wireguard`). It is **opt-in and off by default** (`--wg-auto-mesh`, env `TACHYK_WG_AUTO_MESH`).

- **Local key generation:** When a node starts with `--wg-auto-mesh`, it generates an RFC 7748 X25519 keypair locally using the system CSPRNG (`aws-lc-rs`) and persists the private key atomically with `0600` permissions (`--overlay-wg-key-file`, defaulting to `<work-dir>/wg-mesh.key`). The private key never leaves the node and is never stored in the control plane.
- **Control-plane peer registry & discovery:** Enabling `--wg-auto-mesh` on `tachyk serve` activates the store-backed `WgMeshRegistry` (`wg-mesh/v1/peers/<node>`) and mounts the RBAC-protected discovery API under `/tachyk/v1/wg-mesh/peers` (`GET`, `POST`, `PATCH /peers/{node}/endpoint`, `DELETE /peers/{node}`). Endpoint updates verify that the caller's public key matches the registered peer key. Joining agents also register and watch peers directly over the native binary API, reconciling `tachyk-wg0` peers and pod-CIDR routes on every join, key rotation, endpoint change, or departure.
- **Optional control-plane UDP relay fallback:** Passing `--wg-relay` (and `--wg-relay-addr <ip:port>`, default `0.0.0.0:51821`) on `tachyk serve` enables a bounded UDP relay (`WgUdpRelay`) strictly scoped to authorized mesh peers behind NAT. Frames carry a 20-byte routing header (`TKWG` magic + 8-byte source and destination peer IDs) over unmodified encrypted WireGuard payloads; the control plane never decrypts traffic and drops frames from or to unregistered peers.
- **Prometheus metrics (`/metrics`):** Exposes `tachyk_wg_mesh_enabled`, `tachyk_wg_mesh_peers`, `tachyk_wg_mesh_key_exchanges_total`, `tachyk_wg_mesh_endpoint_updates_total`, `tachyk_wg_mesh_relay_packets_total`, `tachyk_wg_mesh_relay_bytes_total`, and `tachyk_wg_mesh_relay_dropped_packets_total`.
- **Scope limit:** Node-to-node cluster mesh connectivity only — not a client VPN, laptop client, or exit-node network. Existing Tailscale or Headscale deployments remain compatible.

```bash
# Control plane with WireGuard auto-mesh and optional NAT relay fallback
tachyk serve --listen 0.0.0.0:7443 --k8s-http 0.0.0.0:6443 --scheduler \
  --wg-auto-mesh --wg-relay --wg-relay-addr 0.0.0.0:51821

# Worker node joining with automatic local X25519 key generation and peer discovery
tachyk join --url 10.0.0.10:7443 --wg-auto-mesh

# Worker node behind NAT opting into the control-plane relay fallback
tachyk join --url 10.0.0.10:7443 --wg-auto-mesh --wg-relay --wg-relay-addr 203.0.113.10:51821
```
## 9. Pure-Rust Netlink Cutover & eBPF Dataplane (`--ebpf-lb`, `--ebpf-policy`)

- **Netlink Overlay Cutover (`NetlinkExecutor` in `crates/tachyk-net/src/overlay.rs`):** Executes VXLAN interface creation, MTU/UP state, `AF_BRIDGE` FDB entries, permanent ARP neighbors, IPv4 routes (`NETLINK_ROUTE`), and WireGuard device/peer configuration (`NETLINK_GENERIC` `WG_CMD_SET_DEVICE`) directly over `AF_NETLINK`, falling back transparently to `LinuxExecutor` when netlink is unavailable. Tracked via `tachyk_netlink_overlay_ops_total{mode="netlink"|"fallback"}`.
- **Atomic `nf_tables` Service Proxy Cutover (`crates/tachyk-net/src/service_proxy.rs`):** `ServiceProxyReconciler` prioritizes eBPF Service LB (when `--ebpf-lb` is enabled and attached), then pure-Rust `AF_NETLINK` `NETLINK_NETFILTER` atomic batch commits (`render_nftables_batch` + `NftNetlinkClient::commit_batch`), and finally `iptables-restore` as a probed fallback. Tracked via `tachyk_service_proxy_commits_total{backend="ebpf"|"netlink_nftables"|"iptables_fallback"}`.
- **eBPF Service Load Balancing (`crates/tachyk-net/src/ebpf_lb.rs`, `tachyk net --ebpf-lb`):** Pure-Rust `cgroup/connect4`, `cgroup/connect6`, and `sockops` BPF bytecode loaded via `bpf(2)` for ClusterIP and NodePort translation with automatic fallback to netlink `nf_tables`. Tracked via `tachyk_ebpf_lb_syncs_total{mode}`, `tachyk_ebpf_lb_services_active`, and `tachyk_ebpf_lb_backends_active`.
- **eBPF NetworkPolicy Enforcement (`crates/tachyk-net/src/ebpf_policy.rs`, `tachyk net --ebpf-policy`):** Compiles `NetworkPolicyEngine` verdicts into BPF policy and endpoint-state maps, probing Linux 6.6+ TCX hooks, classic TC (`SCHED_CLS`), `cgroup_skb`, and automatic userspace fallback in order. Verified by the NetworkPolicy conformance suite in `crates/tachyk-net/tests/network_policy_conformance.rs` and tracked via `tachyk_ebpf_policy_packets_total{direction,verdict}`, `tachyk_ebpf_policy_syncs_total{hook}`, and `tachyk_ebpf_policy_rules_active`.

## 10. CLI Commands & Tests

- `tachyk svc create|get|list|delete|endpoints ...`
- `tachyk net --addr <uds|tcp> --dns-bind <ip:port> [--proxy-bind <ip:port>] [--proxy-service <ns/name>] [--sockmap] [--ebpf-lb] [--ebpf-policy]`
- `tachyk bench-net --addr <uds|tcp> --dns-addr <ip:port> --proxy-addr <ip:port> ...`
- Verified by unit, E2E, CNI 1.0.0 conformance, WireGuard auto-mesh, and NetworkPolicy conformance tests in `crates/tachyk-net/src/`, `crates/tachyk-net/tests/net_e2e.rs`, `crates/tachyk-net/tests/cni_conformance.rs`, `crates/tachyk-net/tests/wg_mesh_e2e.rs`, `crates/tachyk-compat/tests/wg_mesh_http.rs`, and `crates/tachyk-net/tests/network_policy_conformance.rs`.
