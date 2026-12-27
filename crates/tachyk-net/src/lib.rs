pub mod cni;
pub mod dns;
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

pub use cni::{
    CniBandwidth, CniCommand, CniDns, CniError, CniInterface, CniInvocation, CniIpEntry,
    CniIpamConfig, CniLoadedConfig, CniMetricsSnapshot, CniMode, CniNetworkConfig, CniPluginError,
    CniPortMapping, CniResult, CniRoute, CniRuntimeConfig, CniSettings, CniVersionResult,
    DEFAULT_CNI_BIN_DIR, DEFAULT_CNI_CONF_DIR, ExternalCniRunner, IpamAllocator,
    build_bridge_cni_config, cni_operation_metrics, invoke_cni_plugin, record_cni_operation,
    setup_pod_network,
};
pub use dns::{
    DNS_CLASS_IN, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_ANY, DNS_TYPE_CNAME, DNS_TYPE_PTR,
    DNS_TYPE_SRV, DNS_TYPE_TXT, DnsOutcome, DnsServer, build_dns_query, discover_upstream_dns,
    handle_dns_packet, handle_dns_packet_ex,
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
    NFPROTO_INET, NFPROTO_IPV4, NetlinkLink, NetlinkRouteV4, NftBatchBuilder, RtNetlinkClient,
    probe_nf_tables_available, probe_rtnetlink_available,
};
pub use overlay::{
    DEFAULT_VXLAN_VNI, DEFAULT_WG_LISTEN_PORT, K8S_NODES_PREFIX, LinuxExecutor, OverlayBackend,
    OverlayCommand, OverlayConfig, OverlayDiff, OverlayError, OverlayExecutor, OverlayPeer,
    OverlayPlan, OverlayReconciler, VXLAN_DEVICE, WG_PUBKEY_ANNOTATION, WIREGUARD_DEVICE,
    apply_plan, diff_plans, peers_from_node_objects, peers_from_store, render_vxlan_plan,
    render_wireguard_plan, run_overlay_sync, vtep_mac_for_cidr,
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
    EndpointRegistry, K8S_ENDPOINTSLICES_PREFIX, K8S_PODS_PREFIX, K8S_SERVICES_PREFIX,
    PodDnsRecord, RegistrySnapshot, ServiceEndpoints, ServicePortEntry, run_registry_sync,
};
pub use service_proxy::{ServiceProxyConfig, ServiceProxyReconciler, render_iptables_restore};
pub use sockmap::{
    BpfInsn, SockKey, SockPolicy, SockmapDataplane, SockmapDescriptor, SockmapMetricsSnapshot,
    SockmapMode, build_sk_msg_redirect_program, build_sockmap_descriptor, sockmap_global_metrics,
};
