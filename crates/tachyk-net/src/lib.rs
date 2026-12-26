pub mod cni;
pub mod dns;
pub mod gateway;
pub mod model;
pub mod policy;
pub mod probe;
pub mod proxy;
pub mod registry;
pub mod sockmap;

pub use dns::{
    DNS_CLASS_IN, DNS_TYPE_A, DNS_TYPE_CNAME, DNS_TYPE_SRV, DnsServer, build_dns_query,
    handle_dns_packet,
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
pub use policy::{
    EndpointIdentity, IpBlock, LabelSelector, LabelSelectorRequirement, NetworkPolicy,
    NetworkPolicyEgressRule, NetworkPolicyEngine, NetworkPolicyIngressRule, NetworkPolicyPeer,
    NetworkPolicyPort, PolicyDirection, PolicyProtocol, PolicyVerdict, cidr_contains,
};
pub use probe::NetCapabilities;
pub use proxy::L4ProxyServer;
pub use registry::{EndpointRegistry, RegistrySnapshot, ServiceEndpoints, run_registry_sync};
pub use sockmap::{
    BpfInsn, SockKey, SockPolicy, SockmapDataplane, SockmapDescriptor, SockmapMetricsSnapshot,
    SockmapMode, build_sk_msg_redirect_program, build_sockmap_descriptor,
};
