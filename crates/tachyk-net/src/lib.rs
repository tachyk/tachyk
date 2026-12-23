pub mod cni;
pub mod dns;
pub mod model;
pub mod probe;
pub mod proxy;
pub mod registry;
pub mod sockmap;

pub use dns::{DNS_TYPE_A, DNS_TYPE_SRV, DnsServer, build_dns_query, handle_dns_packet};
pub use model::{
    AlignedAtomicUsize, EndpointTarget, LbPolicy, NetModelError, SERVICES_PREFIX, Service,
    service_key,
};
pub use probe::NetCapabilities;
pub use proxy::L4ProxyServer;
pub use registry::{EndpointRegistry, RegistrySnapshot, ServiceEndpoints, run_registry_sync};
pub use sockmap::{
    BpfInsn, SockKey, SockPolicy, SockmapDataplane, SockmapDescriptor, SockmapMetricsSnapshot,
    SockmapMode, build_sk_msg_redirect_program, build_sockmap_descriptor,
};
