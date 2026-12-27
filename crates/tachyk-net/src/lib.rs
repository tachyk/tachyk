pub mod cni;
pub mod dns;
pub mod dns_config;
pub mod ebpf_lb;
pub mod ebpf_policy;
pub mod gateway;
pub mod model;
pub mod netlink;
pub mod overlay;
pub mod policy;
pub mod probe;
pub mod proxy;
pub mod registry;
pub mod service_proxy;
pub mod sockmap;
pub mod wg_mesh;

pub use cni::{
    CniBandwidth, CniCommand, CniDns, CniError, CniInterface, CniInvocation, CniIpEntry,
    CniIpamConfig, CniLoadedConfig, CniMetricsSnapshot, CniMode, CniNetworkConfig, CniPluginError,
    CniPortMapping, CniResult, CniRoute, CniRuntimeConfig, CniSettings, CniVersionResult,
    DEFAULT_CNI_BIN_DIR, DEFAULT_CNI_CONF_DIR, ExternalCniRunner, IpamAllocator,
    build_bridge_cni_config, cni_operation_metrics, invoke_cni_plugin, record_cni_operation,
    setup_pod_network,
};
pub use dns::{
    DEFAULT_DNS_CACHE_MAX_ENTRIES, DNS_CLASS_IN, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_ANY,
    DNS_TYPE_CNAME, DNS_TYPE_NS, DNS_TYPE_OPT, DNS_TYPE_PTR, DNS_TYPE_SOA, DNS_TYPE_SRV,
    DNS_TYPE_TXT, DnsMetricsSnapshot, DnsOutcome, DnsServer, Edns0Request, K8S_DNS_SPEC_VERSION,
    apply_udp_truncation, build_dns_query, build_dns_query_edns0, discover_upstream_dns,
    discover_upstream_dns_all, dns_metrics, encode_dns_name, extract_a_records,
    extract_aaaa_records, handle_dns_packet, handle_dns_packet_ex, parse_edns0,
};
pub use dns_config::{DnsCache, DnsRuntimeConfig};
pub use ebpf_lb::{
    BackendKey, BackendValueV4, BackendValueV6, EbpfLbMetricsSnapshot, EbpfLbMode,
    EbpfLbSyncReport, EbpfServiceLb, SVC_FLAG_CLUSTER_IP, SVC_FLAG_NODE_PORT, ServiceKeyV4,
    ServiceKeyV6, ServiceValue, build_connect4_lb_program, build_connect6_lb_program,
    build_sockops_lb_program, ebpf_lb_global_metrics,
};
pub use ebpf_policy::{
    EbpfNetworkPolicyEnforcer, EbpfPolicyHook, EbpfPolicyMetricsSnapshot, EbpfPolicySyncReport,
    EndpointPolicyState, PolicyRuleKey, PolicyRuleValue, TC_ACT_OK, TC_ACT_SHOT,
    build_cgroup_skb_policy_program, build_tc_policy_program, ebpf_policy_global_metrics,
};
pub use gateway::{
    Gateway, GatewayClass, GatewayListener, GatewayRouter, HttpBackendRef, HttpHeaderMatch,
    HttpPathMatch, HttpRoute, HttpRouteMatch, HttpRouteRule, ParentReference, PathMatchType,
    ResolvedBackend, RouteRequest,
};
pub use model::{
    AlignedAtomicUsize, EndpointTarget, LbPolicy, NetModelError, SERVICES_PREFIX, Service,
    service_key,
};
pub use netlink::{
    NF_INET_LOCAL_OUT, NF_INET_POST_ROUTING, NF_INET_PRE_ROUTING, NF_IP_PRI_NAT_DST,
    NF_IP_PRI_NAT_SRC, NFPROTO_INET, NFPROTO_IPV4, NetlinkLink, NetlinkRouteV4, NftBatchBuilder,
    NftNetlinkClient, RtNetlinkClient, WgPeerConfig, WireGuardNetlinkClient, decode_base64_32,
    encode_fdb_v4, encode_neigh_v4, encode_route_v4, encode_vxlan_newlink, encode_wg_set_device,
    encode_wireguard_newlink, probe_nf_tables_available, probe_rtnetlink_available,
};
pub use overlay::{
    DEFAULT_VXLAN_VNI, DEFAULT_WG_LISTEN_PORT, K8S_NODES_PREFIX, LinuxExecutor, NetlinkExecutor,
    OverlayBackend, OverlayCommand, OverlayConfig, OverlayDiff, OverlayError, OverlayExecutor,
    OverlayPeer, OverlayPlan, OverlayReconciler, VXLAN_DEVICE, WG_PUBKEY_ANNOTATION,
    WIREGUARD_DEVICE, apply_plan, diff_plans, netlink_overlay_metrics, peers_from_node_objects,
    peers_from_store, render_vxlan_plan, render_wireguard_plan, run_overlay_sync,
    vtep_mac_for_cidr,
};
pub use policy::{
    EndpointIdentity, IpBlock, LabelSelector, LabelSelectorRequirement, NetworkPolicy,
    NetworkPolicyEgressRule, NetworkPolicyEngine, NetworkPolicyIngressRule, NetworkPolicyPeer,
    NetworkPolicyPort, PolicyDirection, PolicyProtocol, PolicyVerdict, cidr_contains,
};
pub use probe::{NetCapabilities, probe_splice_available};
pub use proxy::{
    L4ProxyServer, ProxyForwardMetrics, forward_bidirectional, forward_bidirectional_splice,
    forward_bidirectional_userspace, proxy_forward_metrics,
};
pub use registry::{
    EndpointRegistry, K8S_DNS_CONFIGMAPS_PREFIX, K8S_ENDPOINTSLICES_PREFIX, K8S_PODS_PREFIX,
    K8S_SERVICES_PREFIX, PodDnsRecord, RegistrySnapshot, ServiceEndpoints, ServicePortEntry,
    run_registry_sync,
};
pub use service_proxy::{
    ServiceProxyBackend, ServiceProxyConfig, ServiceProxyMetricsSnapshot, ServiceProxyReconciler,
    render_iptables_restore, render_nftables_batch, service_proxy_metrics,
};
pub use sockmap::{
    BpfInsn, SockKey, SockPolicy, SockmapDataplane, SockmapDescriptor, SockmapMetricsSnapshot,
    SockmapMode, build_sk_msg_redirect_program, build_sockmap_descriptor, sockmap_global_metrics,
};
pub use wg_mesh::{
    DEFAULT_WG_RELAY_PORT, WG_MESH_PEERS_PREFIX, WG_RELAY_HEADER_LEN, WG_RELAY_MAGIC,
    WgEndpointUpdate, WgKeyPair, WgMeshError, WgMeshMetrics, WgMeshMetricsSnapshot, WgMeshRegistry,
    WgPeerRecord, WgPeerRegistration, WgPeerSetResponse, WgRelayClient, WgRelayFrame, WgUdpRelay,
    ensure_local_keypair, peer_id_from_pubkey, peer_id_from_pubkey_bytes, peers_from_wg_mesh_store,
    render_wg_mesh_plan, validate_wg_public_key, wg_mesh_peer_key, x25519,
};
