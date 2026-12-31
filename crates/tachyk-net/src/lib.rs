pub mod acme;
pub mod cni;
pub mod dns;
pub mod dns_config;
pub mod ebpf_lb;
pub mod ebpf_policy;
pub mod gateway;
pub mod gateway_proxy;
pub mod host_firewall;
pub mod model;
pub mod mtu;
pub mod netlink;
pub mod overlay;
pub mod policy;
pub mod probe;
pub mod proxy;
pub mod registry;
pub mod service_proxy;
pub mod sockmap;
pub mod wg_mesh;
pub mod xdp_nodeport;

pub use acme::{
    ACME_ACCOUNTS_PREFIX, ACME_CERTS_PREFIX, ACME_LEASES_PREFIX, ACME_TLS_ALPN_PROTOCOL,
    AcmeChallengeType, AcmeClient, AcmeConfig, AcmeError, ChallengeStore, Dns01Provider,
    LETS_ENCRYPT_PRODUCTION_DIRECTORY, LETS_ENCRYPT_STAGING_DIRECTORY, SniCertResolver,
    StoredCertificate, build_tls_alpn01_cert, certified_key_from_pem, jwk_thumbprint,
    parse_leaf_not_after_from_pem, run_acme_renewal_loop,
};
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
    extract_aaaa_records, handle_dns_packet, handle_dns_packet_ex, handle_dns_packet_for_client,
    parse_edns0,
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
    Gateway, GatewayClass, GatewayListener, GatewayRouter, GatewayTlsConfig, GrpcMethodMatch,
    GrpcRoute, GrpcRouteMatch, GrpcRouteRule, HttpBackendRef, HttpHeader, HttpHeaderFilter,
    HttpHeaderMatch, HttpPathMatch, HttpPathModifier, HttpQueryParamMatch,
    HttpRequestRedirectFilter, HttpRoute, HttpRouteFilter, HttpRouteMatch, HttpRouteRule,
    HttpRouteTimeouts, HttpUrlRewriteFilter, ParentReference, PathMatchType, ResolvedBackend,
    RouteAction, RouteRequest, SecretObjectReference, TACHYK_GATEWAY_CONTROLLER, TlsRoute,
    TlsRouteRule, ValueMatchType, reconcile_gateway_status,
};
pub use gateway_proxy::{
    GatewayMetrics, GatewayProxyConfig, GatewayProxyState, build_gateway_tls_config,
    render_global_prometheus, serve_gateway_proxy, serve_gateway_proxy_on_listeners,
};
pub use host_firewall::{
    HOST_FIREWALL_TABLE, HostFirewallConfig, apply_host_firewall, cluster_peer_set,
    remove_host_firewall, render_cluster_peers_update, render_host_firewall_nftables_rules,
    update_cluster_peers,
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
    NetworkPolicyPort, PolicyDirection, PolicyProtocol, PolicyVerdict, TENANT_ISOLATION_KEY,
    TENANT_ISOLATION_STRICT, cidr_contains, parse_k8s_network_policy,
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
pub use xdp_nodeport::{
    XDP_ABORTED, XDP_DROP, XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE, XDP_PASS, XDP_REDIRECT,
    XDP_SVC_FLAG_CLIENT_IP_AFFINITY, XDP_SVC_FLAG_CLUSTER_IP, XDP_SVC_FLAG_NODE_PORT, XDP_TX,
    XdpAttachMode, XdpBackendKey, XdpBackendValue, XdpCtKey, XdpCtValue, XdpNodePortConfig,
    XdpNodePortFastPath, XdpNodePortMetricsSnapshot, XdpServiceKey, XdpServiceValue, XdpStatsValue,
    XdpSyncReport, build_tc_egress_revnat_program, build_xdp_nodeport_program,
    detect_default_uplink_interface, rfc1624_csum_replace2, rfc1624_csum_replace4,
    xdp_nodeport_global_metrics,
};

pub use tachyk_api::io_uring_net;
