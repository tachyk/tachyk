use crate::dns_config::{DnsCache, DnsRuntimeConfig};
use crate::registry::{EndpointRegistry, RegistrySnapshot, ServiceEndpoints};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_NS: u16 = 2;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_SOA: u16 = 6;
pub const DNS_TYPE_PTR: u16 = 12;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_SRV: u16 = 33;
pub const DNS_TYPE_OPT: u16 = 41;
pub const DNS_TYPE_ANY: u16 = 255;
pub const DNS_CLASS_IN: u16 = 1;

const RCODE_NOERROR: u16 = 0;
const RCODE_FORMERR: u16 = 1;
const RCODE_SERVFAIL: u16 = 2;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_REFUSED: u16 = 5;

const FLAG_TC: u16 = 0x0200;

const DEFAULT_TTL_SECS: u32 = 5;
const NEGATIVE_SOA_TTL_SECS: u32 = 30;
const MAX_CNAME_DEPTH: usize = 8;
const DEFAULT_UDP_MAX_PAYLOAD: usize = 512;
const SERVER_EDNS_UDP_PAYLOAD: u16 = 1232;
const MAX_EDNS_UDP_PAYLOAD: u16 = 4096;
const OPT_RR_WIRE_LEN: usize = 11;
const DEFAULT_CLUSTER_DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 10);
pub const DEFAULT_DNS_CACHE_MAX_ENTRIES: usize = 4096;
pub const K8S_DNS_SPEC_VERSION: &str = "1.1.0";

/// Global low-cardinality DNS Prometheus counters.
static DNS_QUERIES_TOTAL: AtomicU64 = AtomicU64::new(0);
static DNS_CACHE_HITS_TOTAL: AtomicU64 = AtomicU64::new(0);
static DNS_CACHE_MISSES_TOTAL: AtomicU64 = AtomicU64::new(0);
static DNS_UPSTREAM_ERRORS_TOTAL: AtomicU64 = AtomicU64::new(0);
static DNS_TRUNCATED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Snapshot of cumulative DNS counters exported to Prometheus `/metrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsMetricsSnapshot {
    pub queries_total: u64,
    pub cache_hits_total: u64,
    pub cache_misses_total: u64,
    pub upstream_errors_total: u64,
    pub truncated_total: u64,
}

/// Returns cumulative counters for `tachyk_dns_*_total` Prometheus metrics.
pub fn dns_metrics() -> DnsMetricsSnapshot {
    DnsMetricsSnapshot {
        queries_total: DNS_QUERIES_TOTAL.load(Ordering::Relaxed),
        cache_hits_total: DNS_CACHE_HITS_TOTAL.load(Ordering::Relaxed),
        cache_misses_total: DNS_CACHE_MISSES_TOTAL.load(Ordering::Relaxed),
        upstream_errors_total: DNS_UPSTREAM_ERRORS_TOTAL.load(Ordering::Relaxed),
        truncated_total: DNS_TRUNCATED_TOTAL.load(Ordering::Relaxed),
    }
}

/// Parsed EDNS0 `OPT` pseudo-record from an incoming DNS query (RFC 6891).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns0Request {
    pub udp_payload_size: u16,
    pub version: u8,
    pub do_bit: bool,
}

impl Edns0Request {
    #[inline]
    pub fn effective_udp_limit(self) -> usize {
        self.udp_payload_size
            .clamp(DEFAULT_UDP_MAX_PAYLOAD as u16, MAX_EDNS_UDP_PAYLOAD) as usize
    }
}

/// Outcome of in-memory DNS resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsOutcome {
    /// Response written into `out` and ready to send.
    Answered,
    /// Query was malformed/too short; drop silently.
    Drop,
    /// Query is for a non-cluster name (or needs upstream lookup for an external CNAME target).
    NeedsUpstream {
        /// Optional external CNAME target to chase if the question itself was an ExternalName.
        cname_target: Option<String>,
    },
}

/// Parses a single RFC 1035 / RFC 6891 DNS query and writes the response into `out`.
/// Strictly bounds-checked — never panics on malformed/truncated packets.
pub fn handle_dns_packet(query: &[u8], snap: &RegistrySnapshot, out: &mut Vec<u8>) -> bool {
    match handle_dns_packet_ex(query, snap, out) {
        DnsOutcome::Answered => true,
        DnsOutcome::Drop => false,
        DnsOutcome::NeedsUpstream { .. } => {
            // Standalone in-memory call without upstream forwarder already wrote an authoritative
            // fallback response (CNAME-only for ExternalName or NXDOMAIN for unknown external).
            !out.is_empty()
        }
    }
}

/// Extended DNS packet handler that also signals when an external query or ExternalName CNAME
/// target can be forwarded to an upstream resolver.
pub fn handle_dns_packet_ex(
    query: &[u8],
    snap: &RegistrySnapshot,
    out: &mut Vec<u8>,
) -> DnsOutcome {
    handle_dns_packet_for_client(query, None, snap, out)
}

/// Client-aware DNS packet handler that enforces strict multi-tenancy cross-namespace
/// Service/DNS discovery isolation when `client_ip` belongs to a known Pod.
pub fn handle_dns_packet_for_client(
    query: &[u8],
    client_ip: Option<IpAddr>,
    snap: &RegistrySnapshot,
    out: &mut Vec<u8>,
) -> DnsOutcome {
    out.clear();
    if query.len() < 12 {
        return DnsOutcome::Drop;
    }
    DNS_QUERIES_TOTAL.fetch_add(1, Ordering::Relaxed);

    let id = u16::from_be_bytes([query[0], query[1]]);
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    let rd = flags & 0x0100;
    let ra = if rd != 0 { 0x0080 } else { 0 };
    let base_flags = 0x8400 | rd | ra;

    if qdcount == 0 {
        write_header_full(out, id, base_flags | RCODE_FORMERR, 0, 0, 0, 0);
        return DnsOutcome::Answered;
    }

    let Some((qname, qname_end)) = parse_qname(query, 12) else {
        write_header_full(out, id, base_flags | RCODE_FORMERR, 0, 0, 0, 0);
        return DnsOutcome::Answered;
    };
    if qname_end + 4 > query.len() {
        write_header_full(out, id, base_flags | RCODE_FORMERR, 0, 0, 0, 0);
        return DnsOutcome::Answered;
    }

    let qtype = u16::from_be_bytes([query[qname_end], query[qname_end + 1]]);
    let qclass = u16::from_be_bytes([query[qname_end + 2], query[qname_end + 3]]);
    let question_slice = &query[12..qname_end + 4];
    let edns = parse_edns0(query);

    // RFC 6891 Section 6.1.3: unsupported EDNS version -> BADVERS (extended RCODE = 16).
    if let Some(opt) = edns
        && opt.version > 0
    {
        write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 0, 0, 1);
        out.extend_from_slice(question_slice);
        write_opt_record(out, SERVER_EDNS_UDP_PAYLOAD, 1, 0, false);
        return DnsOutcome::Answered;
    }

    let outcome = resolve_local_query(
        id,
        base_flags,
        &qname,
        qtype,
        qclass,
        question_slice,
        client_ip,
        snap,
        out,
    );

    if let Some(opt) = edns
        && !out.is_empty()
    {
        append_opt_record(out, SERVER_EDNS_UDP_PAYLOAD, 0, 0, opt.do_bit);
    }

    outcome
}

#[allow(clippy::too_many_arguments)]
fn resolve_local_query(
    id: u16,
    base_flags: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    question_slice: &[u8],
    client_ip: Option<IpAddr>,
    snap: &RegistrySnapshot,
    out: &mut Vec<u8>,
) -> DnsOutcome {
    if qclass != DNS_CLASS_IN {
        write_header_full(out, id, base_flags | RCODE_NXDOMAIN, 1, 0, 0, 0);
        out.extend_from_slice(question_slice);
        return DnsOutcome::Answered;
    }

    let q_norm = qname.trim_end_matches('.');
    let zone = cluster_zone_for(q_norm);

    // 0. Static hosts overrides from hot-reloaded ConfigMap (kube-system/tachyk-dns or coredns)
    if let Some(host_ips) = snap.dns_config.lookup_host(q_norm) {
        let v4s: Vec<Ipv4Addr> = host_ips
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .collect();
        let v6s: Vec<Ipv6Addr> = host_ips
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V6(v6) => Some(*v6),
                IpAddr::V4(_) => None,
            })
            .collect();
        match qtype {
            DNS_TYPE_A => {
                write_header_full(
                    out,
                    id,
                    base_flags | RCODE_NOERROR,
                    1,
                    v4s.len() as u16,
                    0,
                    0,
                );
                out.extend_from_slice(question_slice);
                for ip in v4s {
                    write_a_record_ptr(out, ip);
                }
            }
            DNS_TYPE_AAAA => {
                write_header_full(
                    out,
                    id,
                    base_flags | RCODE_NOERROR,
                    1,
                    v6s.len() as u16,
                    0,
                    0,
                );
                out.extend_from_slice(question_slice);
                for ip in v6s {
                    write_aaaa_record_ptr(out, ip);
                }
            }
            DNS_TYPE_ANY => {
                let total = (v4s.len() + v6s.len()) as u16;
                write_header_full(out, id, base_flags | RCODE_NOERROR, 1, total, 0, 0);
                out.extend_from_slice(question_slice);
                for ip in v4s {
                    write_a_record_ptr(out, ip);
                }
                for ip in v6s {
                    write_aaaa_record_ptr(out, ip);
                }
            }
            _ => {
                write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 0, 0, 0);
                out.extend_from_slice(question_slice);
            }
        }
        return DnsOutcome::Answered;
    }

    // 1. Kubernetes DNS 1.1.0 Spec: dns-version.<cluster-domain> TXT -> "1.1.0"
    if q_norm == "dns-version.cluster.local" || q_norm == "dns-version.tachyk.local" {
        if qtype == DNS_TYPE_TXT || qtype == DNS_TYPE_ANY {
            write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 1, 0, 0);
            out.extend_from_slice(question_slice);
            write_txt_record_ptr(out, K8S_DNS_SPEC_VERSION);
        } else {
            write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
        }
        return DnsOutcome::Answered;
    }

    // 2. Authoritative zone apex SOA / NS for cluster.local / tachyk.local
    if q_norm == "cluster.local" || q_norm == "tachyk.local" {
        let apex = q_norm;
        match qtype {
            DNS_TYPE_SOA => {
                write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 1, 0, 0);
                out.extend_from_slice(question_slice);
                write_soa_record(out, apex, DEFAULT_TTL_SECS);
            }
            DNS_TYPE_NS => {
                write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 1, 0, 0);
                out.extend_from_slice(question_slice);
                write_ns_record_ptr(out, apex);
            }
            DNS_TYPE_ANY => {
                write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 2, 0, 0);
                out.extend_from_slice(question_slice);
                write_soa_record(out, apex, DEFAULT_TTL_SECS);
                write_ns_record_ptr(out, apex);
            }
            _ => {
                write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, apex);
            }
        }
        return DnsOutcome::Answered;
    }

    // 3. Authoritative nameserver A/AAAA for ns.dns.(cluster|tachyk).local
    if q_norm == "ns.dns.cluster.local" || q_norm == "ns.dns.tachyk.local" {
        let dns_svc = snap.get_service("kube-system", "kube-dns");
        let v4 = dns_svc
            .as_ref()
            .map(|se| se.service.cluster_ip)
            .filter(|ip| !ip.is_unspecified())
            .unwrap_or(DEFAULT_CLUSTER_DNS_IP);
        let v6s: Vec<Ipv6Addr> = dns_svc
            .as_ref()
            .map(|se| se.cluster_ips_v6.clone())
            .unwrap_or_default();
        match qtype {
            DNS_TYPE_A => {
                write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 1, 0, 0);
                out.extend_from_slice(question_slice);
                write_a_record_ptr(out, v4);
            }
            DNS_TYPE_AAAA => {
                if v6s.is_empty() {
                    write_negative_response(
                        out,
                        id,
                        base_flags,
                        RCODE_NOERROR,
                        question_slice,
                        zone,
                    );
                } else {
                    write_header_full(
                        out,
                        id,
                        base_flags | RCODE_NOERROR,
                        1,
                        v6s.len() as u16,
                        0,
                        0,
                    );
                    out.extend_from_slice(question_slice);
                    for ip6 in v6s {
                        write_aaaa_record_ptr(out, ip6);
                    }
                }
            }
            DNS_TYPE_ANY => {
                write_header_full(
                    out,
                    id,
                    base_flags | RCODE_NOERROR,
                    1,
                    (1 + v6s.len()) as u16,
                    0,
                    0,
                );
                out.extend_from_slice(question_slice);
                write_a_record_ptr(out, v4);
                for ip6 in v6s {
                    write_aaaa_record_ptr(out, ip6);
                }
            }
            _ => {
                write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
            }
        }
        return DnsOutcome::Answered;
    }

    // 4. Reverse DNS PTR lookups: IPv4 (<d>.<c>.<b>.<a>.in-addr.arpa) & IPv6 (<32-nibbles>.ip6.arpa)
    if let Some(rev_ip) = parse_in_addr_arpa(q_norm) {
        if qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY {
            let ptr_target = if let Some((ns, svc)) = snap.lookup_cluster_ip(rev_ip) {
                Some(format!("{svc}.{ns}.svc.cluster.local"))
            } else if let Some(pod) = snap.lookup_pod_ip(rev_ip) {
                if let (Some(h), Some(sub)) = (&pod.hostname, &pod.subdomain) {
                    Some(format!("{h}.{sub}.{}.svc.cluster.local", pod.namespace))
                } else {
                    let o = rev_ip.octets();
                    Some(format!(
                        "{}-{}-{}-{}.{}.pod.cluster.local",
                        o[0], o[1], o[2], o[3], pod.namespace
                    ))
                }
            } else {
                None
            };

            if let Some(target) = ptr_target {
                write_ptr_answer(out, id, base_flags, question_slice, &target);
                return DnsOutcome::Answered;
            }
        } else if snap.lookup_cluster_ip(rev_ip).is_some() || snap.lookup_pod_ip(rev_ip).is_some() {
            write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 0, 0, 0);
            out.extend_from_slice(question_slice);
            return DnsOutcome::Answered;
        }
        write_header_full(out, id, base_flags | RCODE_NXDOMAIN, 1, 0, 0, 0);
        out.extend_from_slice(question_slice);
        return DnsOutcome::NeedsUpstream { cname_target: None };
    }

    if let Some(rev_ip6) = parse_ip6_arpa(q_norm) {
        if qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY {
            let ptr_target = if let Some((ns, svc)) = snap.lookup_cluster_ip_v6(rev_ip6) {
                Some(format!("{svc}.{ns}.svc.cluster.local"))
            } else if let Some(pod) = snap.lookup_pod_ip_v6(rev_ip6) {
                if let (Some(h), Some(sub)) = (&pod.hostname, &pod.subdomain) {
                    Some(format!("{h}.{sub}.{}.svc.cluster.local", pod.namespace))
                } else {
                    let dashed = ipv6_to_dashed_label(rev_ip6);
                    Some(format!("{dashed}.{}.pod.cluster.local", pod.namespace))
                }
            } else {
                None
            };

            if let Some(target) = ptr_target {
                write_ptr_answer(out, id, base_flags, question_slice, &target);
                return DnsOutcome::Answered;
            }
        } else if snap.lookup_cluster_ip_v6(rev_ip6).is_some()
            || snap.lookup_pod_ip_v6(rev_ip6).is_some()
        {
            write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 0, 0, 0);
            out.extend_from_slice(question_slice);
            return DnsOutcome::Answered;
        }
        write_header_full(out, id, base_flags | RCODE_NXDOMAIN, 1, 0, 0, 0);
        out.extend_from_slice(question_slice);
        return DnsOutcome::NeedsUpstream { cname_target: None };
    }

    // 5. Kubernetes pod IP DNS: <ip-dashed>.<ns>.pod.(cluster|tachyk).local (IPv4 & IPv6)
    if let Some(pod_ip) = resolve_pod_ip_query(q_norm) {
        match (pod_ip, qtype) {
            (IpAddr::V4(v4), DNS_TYPE_A | DNS_TYPE_ANY) => {
                write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 1, 0, 0);
                out.extend_from_slice(question_slice);
                write_a_record_ptr(out, v4);
            }
            (IpAddr::V6(v6), DNS_TYPE_AAAA | DNS_TYPE_ANY) => {
                write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 1, 0, 0);
                out.extend_from_slice(question_slice);
                write_aaaa_record_ptr(out, v6);
            }
            _ => {
                write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
            }
        }
        return DnsOutcome::Answered;
    }

    // 6. Explicit stub-domain match takes precedence over implicit short-name service heuristics
    //    for non-cluster domains (e.g. `app.corp.internal` or `corp.internal`).
    if !is_cluster_domain(q_norm) && snap.dns_config.match_stub_domain(q_norm).is_some() {
        write_header_full(out, id, base_flags | RCODE_NXDOMAIN, 1, 0, 0, 0);
        out.extend_from_slice(question_slice);
        return DnsOutcome::NeedsUpstream { cname_target: None };
    }

    // 7. Parse cluster service / SRV / headless-pod query
    let Some(parsed) = resolve_service_query(q_norm) else {
        return if is_cluster_domain(q_norm) {
            write_negative_response(out, id, base_flags, RCODE_NXDOMAIN, question_slice, zone);
            DnsOutcome::Answered
        } else {
            write_header_full(out, id, base_flags | RCODE_NXDOMAIN, 1, 0, 0, 0);
            out.extend_from_slice(question_slice);
            DnsOutcome::NeedsUpstream { cname_target: None }
        };
    };

    // 7b. Enforce strict multi-tenancy cross-namespace DNS discovery isolation.
    if let Some(cip) = client_ip {
        let src_pod = match cip {
            IpAddr::V4(v4) => snap.lookup_pod_ip(v4),
            IpAddr::V6(v6) => snap.lookup_pod_ip_v6(v6),
        };
        if let Some(pod) = src_pod
            && pod.namespace != parsed.namespace
        {
            let empty = std::collections::BTreeMap::new();
            let src_ns_labels = snap.namespace_labels.get(&pod.namespace).unwrap_or(&empty);
            let dst_ns_labels = snap
                .namespace_labels
                .get(&parsed.namespace)
                .unwrap_or(&empty);
            if !snap.policy_engine.allows_cross_namespace_discovery(
                &pod.namespace,
                &pod.labels,
                src_ns_labels,
                &parsed.namespace,
                dst_ns_labels,
            ) {
                write_negative_response(out, id, base_flags, RCODE_NXDOMAIN, question_slice, zone);
                return DnsOutcome::Answered;
            }
        }
    }

    // 8. ExternalName services -> CNAME (+ internal recursive chase for A/AAAA/ANY)
    if parsed.pod_hostname.is_none()
        && parsed.srv_port.is_none()
        && let Some(ext_target) = snap.get_external_name(&parsed.namespace, &parsed.service)
    {
        if qtype == DNS_TYPE_CNAME {
            let mut target_wire = Vec::with_capacity(ext_target.len() + 2);
            encode_dns_name(ext_target, &mut target_wire);
            write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 1, 0, 0);
            out.extend_from_slice(question_slice);
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
            out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
            out.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
            out.extend_from_slice(&target_wire);
            return DnsOutcome::Answered;
        }
        if qtype == DNS_TYPE_A || qtype == DNS_TYPE_AAAA || qtype == DNS_TYPE_ANY {
            let mut answers: Vec<Vec<u8>> = Vec::new();
            let mut visited: HashSet<String> = HashSet::new();
            visited.insert(q_norm.to_string());

            let mut cur_owner_is_qname = true;
            let mut cur_owner = q_norm.to_string();
            let mut cur_target = ext_target.trim_end_matches('.').to_ascii_lowercase();
            let mut needs_external_target: Option<String> = None;

            for _ in 0..MAX_CNAME_DEPTH {
                let mut rr = Vec::with_capacity(cur_owner.len() + cur_target.len() + 20);
                if cur_owner_is_qname {
                    rr.extend_from_slice(&[0xC0, 0x0C]);
                    cur_owner_is_qname = false;
                } else {
                    encode_dns_name(&cur_owner, &mut rr);
                }
                let mut target_wire = Vec::with_capacity(cur_target.len() + 2);
                encode_dns_name(&cur_target, &mut target_wire);
                rr.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
                rr.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                rr.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
                rr.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
                rr.extend_from_slice(&target_wire);
                answers.push(rr);

                if !visited.insert(cur_target.clone()) {
                    break;
                }

                // Check static host override first
                if let Some(host_ips) = snap.dns_config.lookup_host(&cur_target) {
                    for &ip in host_ips {
                        match (ip, qtype) {
                            (IpAddr::V4(v4), DNS_TYPE_A | DNS_TYPE_ANY) => {
                                answers.push(build_a_record_named(&cur_target, v4));
                            }
                            (IpAddr::V6(v6), DNS_TYPE_AAAA | DNS_TYPE_ANY) => {
                                answers.push(build_aaaa_record_named(&cur_target, v6));
                            }
                            _ => {}
                        }
                    }
                    break;
                }

                // Try resolving `cur_target` inside cluster registry
                if let Some(pod_ip) = resolve_pod_ip_query(&cur_target) {
                    match (pod_ip, qtype) {
                        (IpAddr::V4(v4), DNS_TYPE_A | DNS_TYPE_ANY) => {
                            answers.push(build_a_record_named(&cur_target, v4));
                        }
                        (IpAddr::V6(v6), DNS_TYPE_AAAA | DNS_TYPE_ANY) => {
                            answers.push(build_aaaa_record_named(&cur_target, v6));
                        }
                        _ => {}
                    }
                    break;
                }
                if let Some(next_q) = resolve_service_query(&cur_target) {
                    if next_q.pod_hostname.is_none()
                        && let Some(next_ext) =
                            snap.get_external_name(&next_q.namespace, &next_q.service)
                    {
                        cur_owner = cur_target;
                        cur_target = next_ext.trim_end_matches('.').to_ascii_lowercase();
                        continue;
                    }
                    if let Some(target_se) = snap.get_service(&next_q.namespace, &next_q.service) {
                        if qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY {
                            for ip in resolve_service_a_ips(
                                snap,
                                &target_se,
                                &next_q.namespace,
                                &next_q.service,
                                next_q.pod_hostname.as_deref(),
                            ) {
                                answers.push(build_a_record_named(&cur_target, ip));
                            }
                        }
                        if qtype == DNS_TYPE_AAAA || qtype == DNS_TYPE_ANY {
                            for ip6 in resolve_service_aaaa_ips(
                                snap,
                                &target_se,
                                &next_q.namespace,
                                &next_q.service,
                                next_q.pod_hostname.as_deref(),
                            ) {
                                answers.push(build_aaaa_record_named(&cur_target, ip6));
                            }
                        }
                        break;
                    }
                }
                // External target not present in local cluster registry
                if !is_cluster_domain(&cur_target) {
                    needs_external_target = Some(cur_target.clone());
                }
                break;
            }

            write_header_full(
                out,
                id,
                base_flags | RCODE_NOERROR,
                1,
                answers.len() as u16,
                0,
                0,
            );
            out.extend_from_slice(question_slice);
            for rr in &answers {
                out.extend_from_slice(rr);
            }
            return match needs_external_target {
                Some(target) => DnsOutcome::NeedsUpstream {
                    cname_target: Some(target),
                },
                None => DnsOutcome::Answered,
            };
        }
        write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
        return DnsOutcome::Answered;
    }

    // 9. Lookup Service (or subdomain-only pod record)
    let maybe_se = snap.get_service(&parsed.namespace, &parsed.service);
    if maybe_se.is_none() {
        // Even if no Service is registered yet, allow <hostname>.<subdomain>.<ns>.svc.cluster.local
        // when a Ready pod declares spec.hostname + spec.subdomain.
        if let Some(ref host) = parsed.pod_hostname {
            let v4s =
                lookup_subdomain_host_ips_v4(snap, &parsed.namespace, &parsed.service, host, false);
            let v6s =
                lookup_subdomain_host_ips_v6(snap, &parsed.namespace, &parsed.service, host, false);
            if !v4s.is_empty() || !v6s.is_empty() {
                match qtype {
                    DNS_TYPE_A => {
                        if v4s.is_empty() {
                            write_negative_response(
                                out,
                                id,
                                base_flags,
                                RCODE_NOERROR,
                                question_slice,
                                zone,
                            );
                        } else {
                            write_header_full(
                                out,
                                id,
                                base_flags | RCODE_NOERROR,
                                1,
                                v4s.len() as u16,
                                0,
                                0,
                            );
                            out.extend_from_slice(question_slice);
                            for ip in v4s {
                                write_a_record_ptr(out, ip);
                            }
                        }
                    }
                    DNS_TYPE_AAAA => {
                        if v6s.is_empty() {
                            write_negative_response(
                                out,
                                id,
                                base_flags,
                                RCODE_NOERROR,
                                question_slice,
                                zone,
                            );
                        } else {
                            write_header_full(
                                out,
                                id,
                                base_flags | RCODE_NOERROR,
                                1,
                                v6s.len() as u16,
                                0,
                                0,
                            );
                            out.extend_from_slice(question_slice);
                            for ip6 in v6s {
                                write_aaaa_record_ptr(out, ip6);
                            }
                        }
                    }
                    DNS_TYPE_ANY => {
                        write_header_full(
                            out,
                            id,
                            base_flags | RCODE_NOERROR,
                            1,
                            (v4s.len() + v6s.len()) as u16,
                            0,
                            0,
                        );
                        out.extend_from_slice(question_slice);
                        for ip in v4s {
                            write_a_record_ptr(out, ip);
                        }
                        for ip6 in v6s {
                            write_aaaa_record_ptr(out, ip6);
                        }
                    }
                    _ => {
                        write_negative_response(
                            out,
                            id,
                            base_flags,
                            RCODE_NOERROR,
                            question_slice,
                            zone,
                        );
                    }
                }
                return DnsOutcome::Answered;
            }
        }
        return if is_cluster_domain(q_norm) || parsed.explicit_svc_domain {
            write_negative_response(out, id, base_flags, RCODE_NXDOMAIN, question_slice, zone);
            DnsOutcome::Answered
        } else {
            write_header_full(out, id, base_flags | RCODE_NXDOMAIN, 1, 0, 0, 0);
            out.extend_from_slice(question_slice);
            DnsOutcome::NeedsUpstream { cname_target: None }
        };
    }

    let se = maybe_se.expect("checked is_some");
    match qtype {
        DNS_TYPE_A => {
            if parsed.srv_port.is_some() {
                write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
                return DnsOutcome::Answered;
            }
            let ips = resolve_service_a_ips(
                snap,
                &se,
                &parsed.namespace,
                &parsed.service,
                parsed.pod_hostname.as_deref(),
            );
            if parsed.pod_hostname.is_some() && ips.is_empty() {
                // RFC 4074: if the pod hostname exists with IPv6 only -> NOERROR NODATA, else NXDOMAIN
                let v6s = resolve_service_aaaa_ips(
                    snap,
                    &se,
                    &parsed.namespace,
                    &parsed.service,
                    parsed.pod_hostname.as_deref(),
                );
                let rcode = if v6s.is_empty() {
                    RCODE_NXDOMAIN
                } else {
                    RCODE_NOERROR
                };
                write_negative_response(out, id, base_flags, rcode, question_slice, zone);
                return DnsOutcome::Answered;
            }
            if ips.is_empty() {
                write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
            } else {
                write_header_full(
                    out,
                    id,
                    base_flags | RCODE_NOERROR,
                    1,
                    ips.len() as u16,
                    0,
                    0,
                );
                out.extend_from_slice(question_slice);
                for ip in ips {
                    write_a_record_ptr(out, ip);
                }
            }
            DnsOutcome::Answered
        }
        DNS_TYPE_AAAA => {
            if parsed.srv_port.is_some() {
                write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
                return DnsOutcome::Answered;
            }
            let ips_v6 = resolve_service_aaaa_ips(
                snap,
                &se,
                &parsed.namespace,
                &parsed.service,
                parsed.pod_hostname.as_deref(),
            );
            if parsed.pod_hostname.is_some() && ips_v6.is_empty() {
                // RFC 4074: if the pod hostname exists with IPv4 only -> NOERROR NODATA, else NXDOMAIN
                let v4s = resolve_service_a_ips(
                    snap,
                    &se,
                    &parsed.namespace,
                    &parsed.service,
                    parsed.pod_hostname.as_deref(),
                );
                let rcode = if v4s.is_empty() {
                    RCODE_NXDOMAIN
                } else {
                    RCODE_NOERROR
                };
                write_negative_response(out, id, base_flags, rcode, question_slice, zone);
                return DnsOutcome::Answered;
            }
            if ips_v6.is_empty() {
                write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
            } else {
                write_header_full(
                    out,
                    id,
                    base_flags | RCODE_NOERROR,
                    1,
                    ips_v6.len() as u16,
                    0,
                    0,
                );
                out.extend_from_slice(question_slice);
                for ip6 in ips_v6 {
                    write_aaaa_record_ptr(out, ip6);
                }
            }
            DnsOutcome::Answered
        }
        DNS_TYPE_SRV => {
            let records = build_srv_records(snap, &se, &parsed, zone);
            if records.is_empty() && parsed.srv_port.is_some() {
                write_negative_response(out, id, base_flags, RCODE_NXDOMAIN, question_slice, zone);
                return DnsOutcome::Answered;
            }
            if records.is_empty() {
                write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
                return DnsOutcome::Answered;
            }
            write_header_full(
                out,
                id,
                base_flags | RCODE_NOERROR,
                1,
                records.len() as u16,
                0,
                0,
            );
            out.extend_from_slice(question_slice);
            for (port, target_fqdn) in records {
                write_srv_record_ptr(out, port, &target_fqdn);
            }
            DnsOutcome::Answered
        }
        DNS_TYPE_ANY => {
            if parsed.srv_port.is_some() {
                let records = build_srv_records(snap, &se, &parsed, zone);
                if records.is_empty() {
                    write_negative_response(
                        out,
                        id,
                        base_flags,
                        RCODE_NXDOMAIN,
                        question_slice,
                        zone,
                    );
                } else {
                    write_header_full(
                        out,
                        id,
                        base_flags | RCODE_NOERROR,
                        1,
                        records.len() as u16,
                        0,
                        0,
                    );
                    out.extend_from_slice(question_slice);
                    for (port, target_fqdn) in records {
                        write_srv_record_ptr(out, port, &target_fqdn);
                    }
                }
                return DnsOutcome::Answered;
            }
            let v4s = resolve_service_a_ips(
                snap,
                &se,
                &parsed.namespace,
                &parsed.service,
                parsed.pod_hostname.as_deref(),
            );
            let v6s = resolve_service_aaaa_ips(
                snap,
                &se,
                &parsed.namespace,
                &parsed.service,
                parsed.pod_hostname.as_deref(),
            );
            if parsed.pod_hostname.is_some() && v4s.is_empty() && v6s.is_empty() {
                write_negative_response(out, id, base_flags, RCODE_NXDOMAIN, question_slice, zone);
                return DnsOutcome::Answered;
            }
            let total = (v4s.len() + v6s.len()) as u16;
            if total == 0 {
                write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
            } else {
                write_header_full(out, id, base_flags | RCODE_NOERROR, 1, total, 0, 0);
                out.extend_from_slice(question_slice);
                for ip in v4s {
                    write_a_record_ptr(out, ip);
                }
                for ip6 in v6s {
                    write_aaaa_record_ptr(out, ip6);
                }
            }
            DnsOutcome::Answered
        }
        _ => {
            // Existing name, unsupported QTYPE -> NOERROR with 0 answers + SOA authority (RFC 4074)
            write_negative_response(out, id, base_flags, RCODE_NOERROR, question_slice, zone);
            DnsOutcome::Answered
        }
    }
}

fn resolve_service_a_ips(
    snap: &RegistrySnapshot,
    se: &ServiceEndpoints,
    namespace: &str,
    svc_name: &str,
    pod_hostname: Option<&str>,
) -> Vec<Ipv4Addr> {
    let mut ips: Vec<Ipv4Addr> = Vec::new();
    if let Some(host) = pod_hostname {
        if se.is_headless() {
            let prefix = format!("pods/{namespace}/");
            for ep in &se.endpoints {
                if let IpAddr::V4(v4) = ep.addr.ip() {
                    let dashed = format!(
                        "{}-{}-{}-{}",
                        v4.octets()[0],
                        v4.octets()[1],
                        v4.octets()[2],
                        v4.octets()[3]
                    );
                    if ep
                        .pod_key
                        .strip_prefix(&prefix)
                        .is_some_and(|name| name == host)
                        || dashed == host
                    {
                        if !ips.contains(&v4) {
                            ips.push(v4);
                        }
                    } else if let Some(pod_rec) = snap.lookup_pod_ip(v4)
                        && (pod_rec.hostname.as_deref() == Some(host) || pod_rec.name == host)
                        && !ips.contains(&v4)
                    {
                        ips.push(v4);
                    }
                }
            }
        }
        for ip in lookup_subdomain_host_ips_v4(
            snap,
            namespace,
            svc_name,
            host,
            se.publish_not_ready_addresses,
        ) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    } else if se.is_headless() {
        for ep in &se.endpoints {
            if let IpAddr::V4(v4) = ep.addr.ip()
                && !ips.contains(&v4)
            {
                ips.push(v4);
            }
        }
    } else if !se.service.cluster_ip.is_unspecified() {
        ips.push(se.service.cluster_ip);
    }
    ips
}

fn resolve_service_aaaa_ips(
    snap: &RegistrySnapshot,
    se: &ServiceEndpoints,
    namespace: &str,
    svc_name: &str,
    pod_hostname: Option<&str>,
) -> Vec<Ipv6Addr> {
    let mut ips: Vec<Ipv6Addr> = Vec::new();
    if let Some(host) = pod_hostname {
        if se.is_headless() {
            let prefix = format!("pods/{namespace}/");
            for ep in &se.endpoints {
                if let IpAddr::V6(v6) = ep.addr.ip() {
                    let dashed = ipv6_to_dashed_label(v6);
                    if ep
                        .pod_key
                        .strip_prefix(&prefix)
                        .is_some_and(|name| name == host)
                        || dashed == host
                    {
                        if !ips.contains(&v6) {
                            ips.push(v6);
                        }
                    } else if let Some(pod_rec) = snap.lookup_pod_ip_v6(v6)
                        && (pod_rec.hostname.as_deref() == Some(host) || pod_rec.name == host)
                        && !ips.contains(&v6)
                    {
                        ips.push(v6);
                    }
                }
            }
        }
        for ip6 in lookup_subdomain_host_ips_v6(
            snap,
            namespace,
            svc_name,
            host,
            se.publish_not_ready_addresses,
        ) {
            if !ips.contains(&ip6) {
                ips.push(ip6);
            }
        }
    } else if se.is_headless() {
        for ep in &se.endpoints {
            if let IpAddr::V6(v6) = ep.addr.ip()
                && !ips.contains(&v6)
            {
                ips.push(v6);
            }
        }
    } else {
        for &ip6 in &se.cluster_ips_v6 {
            if !ips.contains(&ip6) {
                ips.push(ip6);
            }
        }
    }
    ips
}

fn lookup_subdomain_host_ips_v4(
    snap: &RegistrySnapshot,
    namespace: &str,
    subdomain: &str,
    host: &str,
    include_not_ready: bool,
) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    for rec in snap.lookup_subdomain_pods(namespace, subdomain) {
        if !rec.ready && !include_not_ready {
            continue;
        }
        let matches =
            rec.hostname.as_deref() == Some(host) || (rec.hostname.is_none() && rec.name == host);
        if matches && !rec.ip.is_unspecified() && !ips.contains(&rec.ip) {
            ips.push(rec.ip);
        }
    }
    ips
}

fn lookup_subdomain_host_ips_v6(
    snap: &RegistrySnapshot,
    namespace: &str,
    subdomain: &str,
    host: &str,
    include_not_ready: bool,
) -> Vec<Ipv6Addr> {
    let mut ips = Vec::new();
    for rec in snap.lookup_subdomain_pods(namespace, subdomain) {
        if !rec.ready && !include_not_ready {
            continue;
        }
        let matches =
            rec.hostname.as_deref() == Some(host) || (rec.hostname.is_none() && rec.name == host);
        if matches {
            for &ip6 in &rec.ips_v6 {
                if !ips.contains(&ip6) {
                    ips.push(ip6);
                }
            }
        }
    }
    ips
}

fn build_srv_records(
    snap: &RegistrySnapshot,
    se: &ServiceEndpoints,
    parsed: &ParsedServiceQuery,
    domain: &str,
) -> Vec<(u16, String)> {
    let matched_ports: Vec<&crate::registry::ServicePortEntry> =
        if let (Some(port_name), Some(proto)) = (&parsed.srv_port, &parsed.srv_proto) {
            se.ports
                .iter()
                .filter(|p| {
                    p.name.eq_ignore_ascii_case(port_name) && p.protocol.eq_ignore_ascii_case(proto)
                })
                .collect()
        } else {
            se.ports.iter().collect()
        };

    // Fallback for native Service without named ports
    if matched_ports.is_empty() {
        if parsed.srv_port.is_some() && se.ports.iter().any(|p| !p.name.is_empty()) {
            return Vec::new();
        }
        let target_fqdn = format!("{}.{}.svc.{domain}", se.service.name, se.service.namespace);
        return vec![(se.service.port, target_fqdn)];
    }

    let mut out = Vec::new();
    if se.is_headless() {
        let mut seen: HashSet<(u16, String)> = HashSet::new();
        for pe in matched_ports {
            let eps = if pe.endpoints.is_empty() {
                &se.endpoints
            } else {
                &pe.endpoints
            };
            for ep in eps {
                let key_ident = ep
                    .pod_key
                    .strip_prefix(&format!("pods/{}/", se.service.namespace))
                    .filter(|s| !s.is_empty());
                let host_label = key_ident
                    .and_then(|ident| {
                        snap.lookup_subdomain_pods(&se.service.namespace, &se.service.name)
                            .iter()
                            .find(|r| r.hostname.as_deref() == Some(ident) || r.name == ident)
                            .and_then(|r| r.hostname.clone().or_else(|| Some(r.name.clone())))
                            .or_else(|| Some(ident.to_string()))
                    })
                    .or_else(|| match ep.addr.ip() {
                        IpAddr::V4(v4) => snap.lookup_pod_ip(v4).and_then(|r| r.hostname.clone()),
                        IpAddr::V6(v6) => {
                            snap.lookup_pod_ip_v6(v6).and_then(|r| r.hostname.clone())
                        }
                    })
                    .unwrap_or_else(|| match ep.addr.ip() {
                        IpAddr::V4(v4) => {
                            let o = v4.octets();
                            format!("{}-{}-{}-{}", o[0], o[1], o[2], o[3])
                        }
                        IpAddr::V6(v6) => ipv6_to_dashed_label(v6),
                    });
                let fqdn = format!(
                    "{host_label}.{}.{}.svc.{domain}",
                    se.service.name, se.service.namespace
                );
                let item = (ep.addr.port(), fqdn);
                if seen.insert(item.clone()) {
                    out.push(item);
                }
            }
        }
    } else {
        let target_fqdn = format!("{}.{}.svc.{domain}", se.service.name, se.service.namespace);
        for pe in matched_ports {
            out.push((pe.port, target_fqdn.clone()));
        }
    }
    out
}

fn write_ptr_answer(
    out: &mut Vec<u8>,
    id: u16,
    base_flags: u16,
    question_slice: &[u8],
    target: &str,
) {
    let mut target_wire = Vec::with_capacity(target.len() + 2);
    encode_dns_name(target, &mut target_wire);
    write_header_full(out, id, base_flags | RCODE_NOERROR, 1, 1, 0, 0);
    out.extend_from_slice(question_slice);
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
    out.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
    out.extend_from_slice(&target_wire);
}

fn write_a_record_ptr(out: &mut Vec<u8>, ip: Ipv4Addr) {
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
}

fn write_aaaa_record_ptr(out: &mut Vec<u8>, ip: Ipv6Addr) {
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
}

fn write_txt_record_ptr(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    let len = bytes.len().min(255);
    let rdlen = (1 + len) as u16;
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&DNS_TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.push(len as u8);
    out.extend_from_slice(&bytes[..len]);
}

fn write_ns_record_ptr(out: &mut Vec<u8>, zone: &str) {
    let ns_name = format!("ns.dns.{zone}");
    let mut ns_wire = Vec::with_capacity(ns_name.len() + 2);
    encode_dns_name(&ns_name, &mut ns_wire);
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&DNS_TYPE_NS.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
    out.extend_from_slice(&(ns_wire.len() as u16).to_be_bytes());
    out.extend_from_slice(&ns_wire);
}

fn write_soa_record(out: &mut Vec<u8>, zone: &str, ttl: u32) {
    let mname = format!("ns.dns.{zone}");
    let rname = format!("hostmaster.{zone}");
    let mut rdata = Vec::with_capacity(mname.len() + rname.len() + 24);
    encode_dns_name(&mname, &mut rdata);
    encode_dns_name(&rname, &mut rdata);
    rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
    rdata.extend_from_slice(&7200u32.to_be_bytes()); // refresh
    rdata.extend_from_slice(&1800u32.to_be_bytes()); // retry
    rdata.extend_from_slice(&86400u32.to_be_bytes()); // expire
    rdata.extend_from_slice(&NEGATIVE_SOA_TTL_SECS.to_be_bytes()); // minimum (negative TTL)

    encode_dns_name(zone, out);
    out.extend_from_slice(&DNS_TYPE_SOA.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
}

fn write_srv_record_ptr(out: &mut Vec<u8>, port: u16, target_fqdn: &str) {
    let mut target_wire = Vec::with_capacity(target_fqdn.len() + 2);
    encode_dns_name(target_fqdn, &mut target_wire);
    let rdlen = (6 + target_wire.len()) as u16;
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&DNS_TYPE_SRV.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
    out.extend_from_slice(&rdlen.to_be_bytes());
    // priority=0, weight=100, port
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&100u16.to_be_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&target_wire);
}

fn write_negative_response(
    out: &mut Vec<u8>,
    id: u16,
    base_flags: u16,
    rcode: u16,
    question_slice: &[u8],
    zone: &str,
) {
    write_header_full(out, id, base_flags | rcode, 1, 0, 1, 0);
    out.extend_from_slice(question_slice);
    write_soa_record(out, zone, NEGATIVE_SOA_TTL_SECS);
}

fn build_a_record_named(owner: &str, ip: Ipv4Addr) -> Vec<u8> {
    let mut rr = Vec::with_capacity(owner.len() + 18);
    encode_dns_name(owner, &mut rr);
    rr.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    rr.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    rr.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
    rr.extend_from_slice(&4u16.to_be_bytes());
    rr.extend_from_slice(&ip.octets());
    rr
}

fn build_aaaa_record_named(owner: &str, ip: Ipv6Addr) -> Vec<u8> {
    let mut rr = Vec::with_capacity(owner.len() + 30);
    encode_dns_name(owner, &mut rr);
    rr.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
    rr.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    rr.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
    rr.extend_from_slice(&16u16.to_be_bytes());
    rr.extend_from_slice(&ip.octets());
    rr
}

fn write_opt_record(out: &mut Vec<u8>, udp_payload: u16, ext_rcode: u8, version: u8, do_bit: bool) {
    out.push(0); // root owner name
    out.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&udp_payload.to_be_bytes()); // CLASS = requestor UDP payload size
    out.push(ext_rcode);
    out.push(version);
    out.push(if do_bit { 0x80 } else { 0x00 });
    out.push(0x00);
    out.extend_from_slice(&0u16.to_be_bytes()); // RDLEN = 0
}

fn append_opt_record(
    out: &mut Vec<u8>,
    udp_payload: u16,
    ext_rcode: u8,
    version: u8,
    do_bit: bool,
) {
    if out.len() < 12 {
        return;
    }
    let arcount = u16::from_be_bytes([out[10], out[11]]);
    let new_arcount = arcount.saturating_add(1);
    out[10..12].copy_from_slice(&new_arcount.to_be_bytes());
    write_opt_record(out, udp_payload, ext_rcode, version, do_bit);
}

fn write_header_full(
    out: &mut Vec<u8>,
    id: u16,
    flags: u16,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
) {
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&nscount.to_be_bytes());
    out.extend_from_slice(&arcount.to_be_bytes());
}

/// Parses an EDNS0 `OPT` pseudo-record from the Additional section of a DNS packet (RFC 6891).
pub fn parse_edns0(packet: &[u8]) -> Option<Edns0Request> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    if arcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        if pos + 4 > packet.len() {
            return None;
        }
        pos += 4;
    }
    for _ in 0..(ancount + nscount) {
        pos = skip_dns_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos = pos.checked_add(10 + rdlen)?;
        if pos > packet.len() {
            return None;
        }
    }
    for _ in 0..arcount {
        let name_start = pos;
        pos = skip_dns_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let version = packet[pos + 5];
        let flags_hi = packet[pos + 6];
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        let rdata_end = pos.checked_add(10 + rdlen)?;
        if rdata_end > packet.len() {
            return None;
        }
        if rtype == DNS_TYPE_OPT && packet[name_start] == 0 {
            return Some(Edns0Request {
                udp_payload_size: rclass,
                version,
                do_bit: (flags_hi & 0x80) != 0,
            });
        }
        pos = rdata_end;
    }
    None
}

/// Enforces the negotiated UDP payload limit on `pkt`. If `pkt.len() > max_payload`, truncates
/// cleanly at RR boundaries, sets `TC=1`, preserves the Question section and optional EDNS0 `OPT`
/// RR, and increments `tachyk_dns_truncated_total`.
pub fn apply_udp_truncation(
    pkt: &mut Vec<u8>,
    max_payload: usize,
    edns: Option<Edns0Request>,
) -> bool {
    let limit = max_payload.max(DEFAULT_UDP_MAX_PAYLOAD);
    if pkt.len() <= limit || pkt.len() < 12 {
        return false;
    }

    DNS_TRUNCATED_TOTAL.fetch_add(1, Ordering::Relaxed);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    // Locate end of Question section
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        if next + 4 > pkt.len() {
            break;
        }
        pos = next + 4;
    }
    let question_end = pos.min(pkt.len());
    let opt_reserve = if edns.is_some() { OPT_RR_WIRE_LEN } else { 0 };
    let budget = limit.saturating_sub(opt_reserve);

    // Keep as many complete Answer RRs as fit inside `budget`.
    let mut kept_answers = 0u16;
    let mut cut_pos = question_end;
    let mut rr_pos = question_end;
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, rr_pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rr_end = next + 10 + rdlen;
        if rr_end > pkt.len() || rr_end > budget {
            break;
        }
        kept_answers = kept_answers.saturating_add(1);
        cut_pos = rr_end;
        rr_pos = rr_end;
    }

    pkt.truncate(cut_pos);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]) | FLAG_TC;
    pkt[2..4].copy_from_slice(&flags.to_be_bytes());
    pkt[6..8].copy_from_slice(&kept_answers.to_be_bytes());
    pkt[8..10].copy_from_slice(&0u16.to_be_bytes()); // nscount = 0
    pkt[10..12].copy_from_slice(&0u16.to_be_bytes()); // arcount = 0

    if let Some(opt) = edns
        && pkt.len() + OPT_RR_WIRE_LEN <= limit
    {
        append_opt_record(pkt, SERVER_EDNS_UDP_PAYLOAD, 0, 0, opt.do_bit);
    }
    true
}

fn parse_qname(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut labels = Vec::new();
    let mut total_len = 0usize;
    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Reject compression pointers or reserved label types inside QNAME
        if (len & 0xC0) != 0 || len > 63 || pos + len > packet.len() {
            return None;
        }
        total_len += len + 1;
        if total_len > 255 {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    if labels.is_empty() {
        return None;
    }
    Some((labels.join("."), pos))
}

fn parse_question(packet: &[u8]) -> Option<(String, u16, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, qend) = parse_qname(packet, 12)?;
    if qend + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[qend], packet[qend + 1]]);
    let qclass = u16::from_be_bytes([packet[qend + 2], packet[qend + 3]]);
    Some((qname, qtype, qclass))
}

fn parse_in_addr_arpa(qname: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
    match parts.as_slice() {
        [d, c, b, a, "in-addr", "arpa"] => {
            let a = a.parse::<u8>().ok()?;
            let b = b.parse::<u8>().ok()?;
            let c = c.parse::<u8>().ok()?;
            let d = d.parse::<u8>().ok()?;
            Some(Ipv4Addr::new(a, b, c, d))
        }
        _ => None,
    }
}

fn parse_ip6_arpa(qname: &str) -> Option<Ipv6Addr> {
    let parts: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
    if parts.len() != 34 || parts[32] != "ip6" || parts[33] != "arpa" {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..16 {
        let low_nibble = u8::from_str_radix(parts[31 - (2 * i + 1)], 16).ok()?;
        let high_nibble = u8::from_str_radix(parts[31 - (2 * i)], 16).ok()?;
        if parts[31 - (2 * i + 1)].len() != 1 || parts[31 - (2 * i)].len() != 1 {
            return None;
        }
        octets[i] = (high_nibble << 4) | low_nibble;
    }
    Some(Ipv6Addr::from(octets))
}

fn ipv6_to_dashed_label(ip: Ipv6Addr) -> String {
    ip.to_string().replace(':', "-")
}

fn is_cluster_domain(qname: &str) -> bool {
    let q = qname.trim_end_matches('.');
    q == "cluster.local"
        || q.ends_with(".cluster.local")
        || q == "tachyk.local"
        || q.ends_with(".tachyk.local")
}

fn cluster_zone_for(qname: &str) -> &'static str {
    let q = qname.trim_end_matches('.');
    if q == "tachyk.local" || q.ends_with(".tachyk.local") {
        "tachyk.local"
    } else {
        "cluster.local"
    }
}

fn resolve_pod_ip_query(qname: &str) -> Option<IpAddr> {
    let parts: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
    let dashed = match parts.as_slice() {
        [ip, _ns, "pod", "cluster", "local"]
        | [ip, _ns, "pod", "tachyk", "local"]
        | [ip, _ns, "pod"] => *ip,
        _ => return None,
    };
    // IPv4: a-b-c-d
    let v4_parts: Vec<&str> = dashed.split('-').collect();
    if v4_parts.len() == 4
        && let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
            v4_parts[0].parse::<u8>(),
            v4_parts[1].parse::<u8>(),
            v4_parts[2].parse::<u8>(),
            v4_parts[3].parse::<u8>(),
        )
    {
        return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    }
    // IPv6: dashed hex groups (K8s DNS 1.1.0 replaces ':' with '-')
    if dashed.contains('-') {
        let colon_form = dashed.replace('-', ":");
        if let Ok(v6) = colon_form.parse::<Ipv6Addr>() {
            return Some(IpAddr::V6(v6));
        }
    }
    None
}

#[derive(Debug, Clone)]
struct ParsedServiceQuery {
    service: String,
    namespace: String,
    pod_hostname: Option<String>,
    srv_port: Option<String>,
    srv_proto: Option<String>,
    explicit_svc_domain: bool,
}

fn resolve_service_query(qname: &str) -> Option<ParsedServiceQuery> {
    let parts: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
    match parts.as_slice() {
        // _<port>._<proto>.<svc>.<ns>.svc.(cluster|tachyk).local
        [port, proto, svc, ns, "svc", "cluster" | "tachyk", "local"]
            if port.starts_with('_') && proto.starts_with('_') =>
        {
            Some(ParsedServiceQuery {
                service: (*svc).to_string(),
                namespace: (*ns).to_string(),
                pod_hostname: None,
                srv_port: Some(port.trim_start_matches('_').to_string()),
                srv_proto: Some(proto.trim_start_matches('_').to_string()),
                explicit_svc_domain: true,
            })
        }
        // <hostname>.<svc>.<ns>.svc.(cluster|tachyk).local (headless/subdomain pod DNS)
        [host, svc, ns, "svc", "cluster" | "tachyk", "local"] | [host, svc, ns, "svc"] => {
            Some(ParsedServiceQuery {
                service: (*svc).to_string(),
                namespace: (*ns).to_string(),
                pod_hostname: Some((*host).to_string()),
                srv_port: None,
                srv_proto: None,
                explicit_svc_domain: true,
            })
        }
        // <svc>.<ns>.svc.(cluster|tachyk).local
        [svc, ns, "svc", "cluster" | "tachyk", "local"] => Some(ParsedServiceQuery {
            service: (*svc).to_string(),
            namespace: (*ns).to_string(),
            pod_hostname: None,
            srv_port: None,
            srv_proto: None,
            explicit_svc_domain: true,
        }),
        // <svc>.<ns>.svc
        [svc, ns, "svc"] => Some(ParsedServiceQuery {
            service: (*svc).to_string(),
            namespace: (*ns).to_string(),
            pod_hostname: None,
            srv_port: None,
            srv_proto: None,
            explicit_svc_domain: true,
        }),
        // <svc>.<ns>
        [svc, ns] => Some(ParsedServiceQuery {
            service: (*svc).to_string(),
            namespace: (*ns).to_string(),
            pod_hostname: None,
            srv_port: None,
            srv_proto: None,
            explicit_svc_domain: false,
        }),
        // <svc> (default namespace)
        [svc] if !svc.is_empty() => Some(ParsedServiceQuery {
            service: (*svc).to_string(),
            namespace: "default".to_string(),
            pod_hostname: None,
            srv_port: None,
            srv_proto: None,
            explicit_svc_domain: false,
        }),
        _ => None,
    }
}

/// Encodes a domain name in RFC 1035 label format.
pub fn encode_dns_name(name: &str, out: &mut Vec<u8>) {
    for label in name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            continue;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
}

/// Builds a standard RFC 1035 DNS query packet (useful for CLI, tests, and benchmarks).
pub fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    write_header_full(&mut buf, id, 0x0100, 1, 0, 0, 0);
    encode_dns_name(name, &mut buf);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    buf
}

/// Builds an RFC 6891 EDNS0 DNS query packet carrying an `OPT` pseudo-record.
pub fn build_dns_query_edns0(
    id: u16,
    name: &str,
    qtype: u16,
    udp_payload: u16,
    version: u8,
    do_bit: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(80);
    write_header_full(&mut buf, id, 0x0100, 1, 0, 0, 1);
    encode_dns_name(name, &mut buf);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    write_opt_record(&mut buf, udp_payload, 0, version, do_bit);
    buf
}

fn bind_udp_socket(addr: SocketAddr, reuseport: bool) -> io::Result<(UdpSocket, bool)> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let mut applied_reuseport = false;
    #[cfg(unix)]
    if reuseport {
        let val: libc::c_int = 1;
        use std::os::fd::AsRawFd;
        // SAFETY: valid fd and properly aligned c_int pointer.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&val as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        applied_reuseport = rc == 0;
    }
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok((UdpSocket::from_std(std_sock)?, applied_reuseport))
}

fn parse_all_upstream_dns_from_resolv(raw: &str, allow_stub_loopback: bool) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in raw.lines() {
        if let Some(rest) = line.trim().strip_prefix("nameserver ") {
            let Some(ip_str) = rest.split_whitespace().next() else {
                continue;
            };
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                let usable = if !ip.is_loopback() {
                    true
                } else {
                    allow_stub_loopback
                        && ip != IpAddr::V4(Ipv4Addr::LOCALHOST)
                        && ip != IpAddr::V6(Ipv6Addr::LOCALHOST)
                };
                if usable {
                    let sa = SocketAddr::new(ip, 53);
                    if !out.contains(&sa) {
                        out.push(sa);
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
fn parse_upstream_dns_from_resolv(raw: &str, allow_stub_loopback: bool) -> Option<SocketAddr> {
    parse_all_upstream_dns_from_resolv(raw, allow_stub_loopback)
        .into_iter()
        .next()
}

/// Discovers ALL usable upstream nameservers from host resolver files (deduplicated, in order).
/// Prefers non-loopback entries from `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf`,
/// falling back to systemd-resolved stub addresses (e.g. `127.0.0.53:53`) when only stub entries exist.
pub fn discover_upstream_dns_all() -> Vec<SocketAddr> {
    let mut upstreams = Vec::new();
    let etc_raw = std::fs::read_to_string("/etc/resolv.conf").ok();
    if let Some(ref raw) = etc_raw {
        for addr in parse_all_upstream_dns_from_resolv(raw, false) {
            if !upstreams.contains(&addr) {
                upstreams.push(addr);
            }
        }
    }
    if let Ok(systemd_raw) = std::fs::read_to_string("/run/systemd/resolve/resolv.conf") {
        for addr in parse_all_upstream_dns_from_resolv(&systemd_raw, false) {
            if !upstreams.contains(&addr) {
                upstreams.push(addr);
            }
        }
    }
    if upstreams.is_empty()
        && let Some(ref raw) = etc_raw
    {
        for addr in parse_all_upstream_dns_from_resolv(raw, true) {
            if !upstreams.contains(&addr) {
                upstreams.push(addr);
            }
        }
    }
    upstreams
}

/// Discovers the first usable upstream nameserver from host resolver files.
pub fn discover_upstream_dns() -> Option<SocketAddr> {
    discover_upstream_dns_all().into_iter().next()
}

async fn forward_udp_upstream(upstream: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let bind_addr: SocketAddr = match upstream {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().ok()?,
        SocketAddr::V6(_) => "[::]:0".parse().ok()?,
    };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    sock.connect(upstream).await.ok()?;
    sock.send(query).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_millis(1500), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    buf.truncate(n);
    Some(buf)
}

async fn forward_tcp_upstream(upstream: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let mut stream =
        tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(upstream))
            .await
            .ok()?
            .ok()?;
    let _ = stream.set_nodelay(true);
    let qlen = u16::try_from(query.len()).ok()?;
    tokio::time::timeout(Duration::from_millis(1500), async {
        stream.write_all(&qlen.to_be_bytes()).await?;
        stream.write_all(query).await?;
        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if rlen < 12 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated upstream TCP response",
            ));
        }
        let mut resp = vec![0u8; rlen];
        stream.read_exact(&mut resp).await?;
        Ok::<Vec<u8>, io::Error>(resp)
    })
    .await
    .ok()?
    .ok()
}

/// Forwards a DNS query across an ordered list of upstreams with failover on timeout,
/// I/O error, `SERVFAIL`, or `REFUSED`, and automatic TCP retry if an upstream sets `TC=1`.
async fn forward_with_failover(upstreams: &[SocketAddr], query: &[u8]) -> Option<Vec<u8>> {
    let mut last_resp: Option<Vec<u8>> = None;
    for &up in upstreams {
        let maybe_resp = match forward_udp_upstream(up, query).await {
            Some(resp) if resp.len() >= 12 => {
                let flags = u16::from_be_bytes([resp[2], resp[3]]);
                if (flags & FLAG_TC) != 0 {
                    // Retry over TCP to get the full untruncated answer from upstream
                    forward_tcp_upstream(up, query).await.or(Some(resp))
                } else {
                    Some(resp)
                }
            }
            _ => None,
        };

        let Some(resp) = maybe_resp else {
            DNS_UPSTREAM_ERRORS_TOTAL.fetch_add(1, Ordering::Relaxed);
            continue;
        };

        let rcode = u16::from_be_bytes([resp[2], resp[3]]) & 0x000F;
        if rcode == RCODE_SERVFAIL || rcode == RCODE_REFUSED {
            DNS_UPSTREAM_ERRORS_TOTAL.fetch_add(1, Ordering::Relaxed);
            last_resp = Some(resp);
            continue;
        }
        return Some(resp);
    }
    last_resp
}

fn select_upstreams<'a>(
    qname: &str,
    cfg: &'a DnsRuntimeConfig,
    default_upstreams: &'a [SocketAddr],
) -> &'a [SocketAddr] {
    if let Some(stub) = cfg.match_stub_domain(qname) {
        return stub;
    }
    if !cfg.upstream_nameservers.is_empty() {
        return &cfg.upstream_nameservers;
    }
    default_upstreams
}

/// Resolves a DNS query against the in-memory `RegistrySnapshot`, falling back to
/// stub/custom/default upstreams with LRU+TTL caching and UDP truncation enforcement.
async fn resolve_with_upstream(
    query: &[u8],
    client_ip: Option<IpAddr>,
    snap: &RegistrySnapshot,
    default_upstreams: &[SocketAddr],
    cache: &DnsCache,
    is_udp: bool,
    tx_buf: &mut Vec<u8>,
) -> bool {
    let edns = parse_edns0(query);
    let max_udp = edns.map_or(DEFAULT_UDP_MAX_PAYLOAD, Edns0Request::effective_udp_limit);

    let outcome = handle_dns_packet_for_client(query, client_ip, snap, tx_buf);
    match outcome {
        DnsOutcome::Answered => {}
        DnsOutcome::Drop => return false,
        DnsOutcome::NeedsUpstream { cname_target } => {
            if let Some((qname, qtype, qclass)) = parse_question(query) {
                let req_id = u16::from_be_bytes([query[0], query[1]]);
                if let Some(target) = cname_target {
                    let chase_qtype = if qtype == DNS_TYPE_AAAA {
                        DNS_TYPE_AAAA
                    } else {
                        DNS_TYPE_A
                    };
                    let upstreams = select_upstreams(&target, &snap.dns_config, default_upstreams);
                    if !upstreams.is_empty() {
                        let up_resp = if let Some(hit) =
                            cache.get(&target, chase_qtype, DNS_CLASS_IN, 0x7A7A)
                        {
                            DNS_CACHE_HITS_TOTAL.fetch_add(1, Ordering::Relaxed);
                            Some(hit)
                        } else {
                            DNS_CACHE_MISSES_TOTAL.fetch_add(1, Ordering::Relaxed);
                            let sub_q = build_dns_query(0x7A7A, &target, chase_qtype);
                            let resp = forward_with_failover(upstreams, &sub_q).await;
                            if let Some(ref r) = resp {
                                cache.insert(&target, chase_qtype, DNS_CLASS_IN, r);
                            }
                            resp
                        };

                        if let Some(up_resp) = up_resp {
                            let extra_rrs: Vec<Vec<u8>> = if chase_qtype == DNS_TYPE_AAAA {
                                extract_aaaa_records(&up_resp)
                                    .into_iter()
                                    .map(|ip6| build_aaaa_record_named(&target, ip6))
                                    .collect()
                            } else {
                                extract_a_records(&up_resp)
                                    .into_iter()
                                    .map(|ip4| build_a_record_named(&target, ip4))
                                    .collect()
                            };
                            if !extra_rrs.is_empty() && tx_buf.len() >= 12 {
                                // Strip any trailing OPT RR before appending answers, then re-append OPT
                                let had_opt = edns.is_some();
                                if had_opt && tx_buf.len() >= 12 + OPT_RR_WIRE_LEN {
                                    let ar = u16::from_be_bytes([tx_buf[10], tx_buf[11]]);
                                    if ar > 0 {
                                        tx_buf[10..12].copy_from_slice(&(ar - 1).to_be_bytes());
                                        tx_buf.truncate(tx_buf.len() - OPT_RR_WIRE_LEN);
                                    }
                                }
                                let cur_ancount = u16::from_be_bytes([tx_buf[6], tx_buf[7]]);
                                let new_ancount =
                                    cur_ancount.saturating_add(extra_rrs.len() as u16);
                                tx_buf[6..8].copy_from_slice(&new_ancount.to_be_bytes());
                                for rr in extra_rrs {
                                    tx_buf.extend_from_slice(&rr);
                                }
                                if let Some(opt) = edns {
                                    append_opt_record(
                                        tx_buf,
                                        SERVER_EDNS_UDP_PAYLOAD,
                                        0,
                                        0,
                                        opt.do_bit,
                                    );
                                }
                            }
                        }
                    }
                } else {
                    let upstreams = select_upstreams(&qname, &snap.dns_config, default_upstreams);
                    if !upstreams.is_empty() {
                        let up_resp = if let Some(hit) = cache.get(&qname, qtype, qclass, req_id) {
                            DNS_CACHE_HITS_TOTAL.fetch_add(1, Ordering::Relaxed);
                            Some(hit)
                        } else {
                            DNS_CACHE_MISSES_TOTAL.fetch_add(1, Ordering::Relaxed);
                            let resp = forward_with_failover(upstreams, query).await;
                            if let Some(ref r) = resp {
                                cache.insert(&qname, qtype, qclass, r);
                            }
                            resp
                        };
                        if let Some(up_resp) = up_resp {
                            tx_buf.clear();
                            tx_buf.extend_from_slice(&up_resp);
                        }
                    }
                }
            }
        }
    }

    if tx_buf.is_empty() {
        return false;
    }

    if is_udp {
        apply_udp_truncation(tx_buf, max_udp, edns);
    }
    true
}

/// Extracts IPv4 A record addresses from a DNS response packet.
pub fn extract_a_records(pkt: &[u8]) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    if pkt.len() < 12 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return ips;
        };
        if next + 4 > pkt.len() {
            return ips;
        }
        pos = next + 4;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                pkt[rdata_start],
                pkt[rdata_start + 1],
                pkt[rdata_start + 2],
                pkt[rdata_start + 3],
            ));
        }
        pos = rdata_start + rdlen;
    }
    ips
}

/// Extracts IPv6 AAAA record addresses from a DNS response packet.
pub fn extract_aaaa_records(pkt: &[u8]) -> Vec<Ipv6Addr> {
    let mut ips = Vec::new();
    if pkt.len() < 12 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return ips;
        };
        if next + 4 > pkt.len() {
            return ips;
        }
        pos = next + 4;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == DNS_TYPE_AAAA
            && rclass == DNS_CLASS_IN
            && rdlen == 16
            && let Ok(octets) = <[u8; 16]>::try_from(&pkt[rdata_start..rdata_start + 16])
        {
            ips.push(Ipv6Addr::from(octets));
        }
        pos = rdata_start + rdlen;
    }
    ips
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < pkt.len() && steps < 128 {
        steps += 1;
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if pos + 2 <= pkt.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
    None
}

async fn handle_tcp_dns_client(
    mut stream: TcpStream,
    registry: Arc<EndpointRegistry>,
    upstreams: Arc<Vec<SocketAddr>>,
    cache: Arc<DnsCache>,
) {
    let _ = stream.set_nodelay(true);
    let mut tx_buf = Vec::with_capacity(1024);
    loop {
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if qlen < 12 {
            break;
        }
        let mut qbuf = vec![0u8; qlen];
        match tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut qbuf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let snap = registry.snapshot();
        let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
        if resolve_with_upstream(
            &qbuf,
            peer_ip,
            &snap,
            &upstreams,
            &cache,
            false,
            &mut tx_buf,
        )
        .await
            && tx_buf.len() <= u16::MAX as usize
        {
            let rlen = (tx_buf.len() as u16).to_be_bytes();
            if stream.write_all(&rlen).await.is_err() || stream.write_all(&tx_buf).await.is_err() {
                break;
            }
        }
    }
}

/// Zero-allocation-hot-path in-memory Kubernetes DNS 1.1.0 server
/// (UDP + TCP, SO_REUSEPORT, EDNS0, dual-stack, stub domains, multi-upstream failover & LRU+TTL cache).
pub struct DnsServer {
    sockets: Vec<Arc<UdpSocket>>,
    tcp_listener: Option<TcpListener>,
    local_addr: SocketAddr,
    registry: Arc<EndpointRegistry>,
    upstreams: Arc<Vec<SocketAddr>>,
    cache: Arc<DnsCache>,
}

impl DnsServer {
    pub fn bind(addr: SocketAddr, registry: Arc<EndpointRegistry>) -> io::Result<Self> {
        Self::bind_with_config(addr, registry, Vec::new(), DEFAULT_DNS_CACHE_MAX_ENTRIES)
    }

    pub fn bind_with_upstream(
        addr: SocketAddr,
        registry: Arc<EndpointRegistry>,
        upstream: Option<SocketAddr>,
    ) -> io::Result<Self> {
        let upstreams = upstream.into_iter().collect();
        Self::bind_with_config(addr, registry, upstreams, DEFAULT_DNS_CACHE_MAX_ENTRIES)
    }

    pub fn bind_with_config(
        addr: SocketAddr,
        registry: Arc<EndpointRegistry>,
        upstreams: Vec<SocketAddr>,
        cache_max_entries: usize,
    ) -> io::Result<Self> {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 8);

        let bind_tcp = |target: SocketAddr| -> io::Result<TcpListener> {
            let domain = match target {
                SocketAddr::V4(_) => Domain::IPV4,
                SocketAddr::V6(_) => Domain::IPV6,
            };
            let s = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            let _ = s.set_reuse_address(true);
            s.set_nonblocking(true)?;
            s.bind(&target.into())?;
            s.listen(1024)?;
            let std_l: std::net::TcpListener = s.into();
            TcpListener::from_std(std_l)
        };

        // When an ephemeral port (0) is requested, UDP and TCP allocate from independent
        // port pools on Linux/BSD; retry up to 16 times if the companion TCP port is already
        // occupied so both UDP and TCP bind cleanly to the same port (RFC 1035 Section 4.2.2).
        let max_attempts = if addr.port() == 0 { 16 } else { 1 };
        let mut chosen: Option<(UdpSocket, bool, SocketAddr, Option<TcpListener>)> = None;
        for attempt in 0..max_attempts {
            let (first, reuseport_ok) = bind_udp_socket(addr, true)?;
            let local_addr = first.local_addr()?;
            match bind_tcp(local_addr) {
                Ok(tcp) => {
                    chosen = Some((first, reuseport_ok, local_addr, Some(tcp)));
                    break;
                }
                Err(e)
                    if addr.port() == 0
                        && attempt + 1 < max_attempts
                        && e.kind() == io::ErrorKind::AddrInUse =>
                {
                    continue;
                }
                Err(_) => {
                    chosen = Some((first, reuseport_ok, local_addr, None));
                    break;
                }
            }
        }
        let (first, reuseport_ok, local_addr, tcp_listener) =
            chosen.expect("at least one DNS bind attempt always executes");

        let mut sockets = Vec::with_capacity(if reuseport_ok && addr.port() != 0 {
            workers
        } else {
            1
        });
        sockets.push(Arc::new(first));

        // Only bind multiple SO_REUSEPORT workers when an explicit port was requested.
        if reuseport_ok && addr.port() != 0 {
            for _ in 1..workers {
                if let Ok((sock, _)) = bind_udp_socket(local_addr, true) {
                    sockets.push(Arc::new(sock));
                }
            }
        }

        Ok(Self {
            sockets,
            tcp_listener,
            local_addr,
            registry,
            upstreams: Arc::new(upstreams),
            cache: Arc::new(DnsCache::new(cache_max_entries)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn worker_count(&self) -> usize {
        self.sockets.len()
    }

    pub fn has_tcp(&self) -> bool {
        self.tcp_listener.is_some()
    }

    pub fn cache(&self) -> Arc<DnsCache> {
        Arc::clone(&self.cache)
    }

    pub async fn serve<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()>,
    {
        let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
        let mut tasks = Vec::with_capacity(self.sockets.len() + 1);

        for sock in self.sockets {
            let reg = Arc::clone(&self.registry);
            let upstreams = Arc::clone(&self.upstreams);
            let cache = Arc::clone(&self.cache);
            let mut stop_rx = stop_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                let mut rx_buf = [0u8; 4096];
                let mut tx_buf = Vec::with_capacity(1232);
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.recv() => break,
                        res = sock.recv_from(&mut rx_buf) => {
                            if let Ok((n, peer)) = res {
                                let snap = reg.snapshot();
                                if resolve_with_upstream(
                                    &rx_buf[..n],
                                    Some(peer.ip()),
                                    &snap,
                                    &upstreams,
                                    &cache,
                                    true,
                                    &mut tx_buf,
                                )
                                .await
                                {
                                    let _ = sock.send_to(&tx_buf, peer).await;
                                }
                            }
                        }
                    }
                }
            }));
        }

        if let Some(listener) = self.tcp_listener {
            let reg = Arc::clone(&self.registry);
            let upstreams = Arc::clone(&self.upstreams);
            let cache = Arc::clone(&self.cache);
            let mut stop_rx = stop_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.recv() => break,
                        res = listener.accept() => {
                            if let Ok((stream, _peer)) = res {
                                let reg_c = Arc::clone(&reg);
                                let up_c = Arc::clone(&upstreams);
                                let cache_c = Arc::clone(&cache);
                                tokio::spawn(handle_tcp_dns_client(stream, reg_c, up_c, cache_c));
                            }
                        }
                    }
                }
            }));
        }

        shutdown.await;
        let _ = stop_tx.send(());
        for t in tasks {
            let _ = t.await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{LbPolicy, Service};
    use serde_json::json;
    use std::collections::BTreeMap;

    fn parse_response_header(pkt: &[u8]) -> (u16, u16, u16) {
        let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
        let rcode = flags & 0x000F;
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
        (flags, rcode, ancount)
    }

    #[test]
    fn ptr_resolves_service_cluster_ip_and_pod_ip() {
        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/dns-test/my-svc".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "my-svc", "namespace": "dns-test" },
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.0.41",
                    "ports": [{ "name": "http", "protocol": "TCP", "port": 80 }]
                }
            }))
            .unwrap(),
        );
        reg.upsert_k8s_pod_json(
            "k8s/v1/pods/dns-test/pod-a".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "pod-a", "namespace": "dns-test" },
                "spec": { "hostname": "querier-1", "subdomain": "sub-svc" },
                "status": {
                    "phase": "Running",
                    "podIP": "10.244.1.25",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            }))
            .unwrap(),
        );

        let snap = reg.snapshot();
        let mut out = Vec::new();
        let q_svc = build_dns_query(0x1001, "41.0.96.10.in-addr.arpa", DNS_TYPE_PTR);
        assert!(handle_dns_packet(&q_svc, &snap, &mut out));
        let (_flags, rcode, ancount) = parse_response_header(&out);
        assert_eq!(rcode, RCODE_NOERROR);
        assert_eq!(ancount, 1);
        let wire_str = String::from_utf8_lossy(&out);
        assert!(wire_str.contains("my-svc"));
        assert!(wire_str.contains("dns-test"));

        let q_pod = build_dns_query(0x1002, "25.1.244.10.in-addr.arpa", DNS_TYPE_PTR);
        assert!(handle_dns_packet(&q_pod, &snap, &mut out));
        let (_flags, rcode, ancount) = parse_response_header(&out);
        assert_eq!(rcode, RCODE_NOERROR);
        assert_eq!(ancount, 1);
        let wire_pod = String::from_utf8_lossy(&out);
        assert!(wire_pod.contains("querier-1"));
        assert!(wire_pod.contains("sub-svc"));
    }

    #[test]
    fn external_name_chases_internal_cluster_service_on_a_query() {
        let reg = EndpointRegistry::new();
        reg.upsert_service(
            "services/default/target-svc".to_string(),
            Service {
                namespace: "default".to_string(),
                name: "target-svc".to_string(),
                cluster_ip: Ipv4Addr::new(10, 96, 4, 20),
                port: 80,
                target_port: 8080,
                selector: BTreeMap::new(),
                lb_policy: LbPolicy::RoundRobin,
            },
        );
        reg.upsert_external_name(
            "ns1".to_string(),
            "ext-svc".to_string(),
            "target-svc.default.svc.cluster.local".to_string(),
        );

        let snap = reg.snapshot();
        let mut out = Vec::new();
        let q = build_dns_query(0x2001, "ext-svc.ns1.svc.cluster.local", DNS_TYPE_A);
        assert!(handle_dns_packet(&q, &snap, &mut out));
        let (_flags, rcode, ancount) = parse_response_header(&out);
        assert_eq!(rcode, RCODE_NOERROR);
        assert_eq!(ancount, 2, "must include CNAME + chased A record");
        assert_eq!(extract_a_records(&out), vec![Ipv4Addr::new(10, 96, 4, 20)]);
    }

    #[test]
    fn pod_hostname_and_subdomain_resolve_even_when_pod_name_differs() {
        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/dns-6492/dns-test-service-2".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "dns-test-service-2", "namespace": "dns-6492" },
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "None",
                    "selector": { "app": "querier" },
                    "ports": [{ "name": "http", "protocol": "TCP", "port": 80 }]
                }
            }))
            .unwrap(),
        );
        reg.upsert_k8s_pod_json(
            "k8s/v1/pods/dns-6492/dns-test-pod-abc".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": {
                    "name": "dns-test-pod-abc",
                    "namespace": "dns-6492",
                    "labels": { "app": "querier" }
                },
                "spec": {
                    "hostname": "dns-querier-2",
                    "subdomain": "dns-test-service-2"
                },
                "status": {
                    "phase": "Running",
                    "podIP": "10.244.0.77",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            }))
            .unwrap(),
        );

        let snap = reg.snapshot();
        let mut out = Vec::new();
        let q = build_dns_query(
            0x3001,
            "dns-querier-2.dns-test-service-2.dns-6492.svc.cluster.local",
            DNS_TYPE_A,
        );
        assert!(handle_dns_packet(&q, &snap, &mut out));
        let (_flags, rcode, ancount) = parse_response_header(&out);
        assert_eq!(rcode, RCODE_NOERROR);
        assert_eq!(ancount, 1);
        assert_eq!(extract_a_records(&out), vec![Ipv4Addr::new(10, 244, 0, 77)]);
    }

    #[test]
    fn parse_upstream_dns_handles_systemd_resolved_stub_and_real_upstreams() {
        let stub_only = "# systemd-resolved\nnameserver 127.0.0.53\noptions edns0 trust-ad\n";
        assert_eq!(parse_upstream_dns_from_resolv(stub_only, false), None);
        assert_eq!(
            parse_upstream_dns_from_resolv(stub_only, true),
            Some("127.0.0.53:53".parse().unwrap())
        );

        let localhost_only = "nameserver 127.0.0.1\n";
        assert_eq!(parse_upstream_dns_from_resolv(localhost_only, true), None);

        let mixed = "nameserver 127.0.0.53\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n";
        assert_eq!(
            parse_upstream_dns_from_resolv(mixed, false),
            Some("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_all_upstream_dns_from_resolv(mixed, false),
            vec!["1.1.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()]
        );
    }

    #[test]
    fn srv_matches_named_port_and_protocol() {
        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/default/multi".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "multi", "namespace": "default" },
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.2.10",
                    "ports": [
                        { "name": "http", "protocol": "TCP", "port": 8080, "targetPort": 80 },
                        { "name": "dns", "protocol": "UDP", "port": 5353, "targetPort": 53 }
                    ]
                }
            }))
            .unwrap(),
        );
        let snap = reg.snapshot();
        let mut out = Vec::new();
        let q = build_dns_query(
            0x4001,
            "_dns._udp.multi.default.svc.cluster.local",
            DNS_TYPE_SRV,
        );
        assert!(handle_dns_packet(&q, &snap, &mut out));
        let (_flags, rcode, ancount) = parse_response_header(&out);
        assert_eq!(rcode, RCODE_NOERROR);
        assert_eq!(ancount, 1);
        assert!(out.windows(2).any(|w| w == 5353u16.to_be_bytes()));

        let q_bad = build_dns_query(
            0x4002,
            "_missing._tcp.multi.default.svc.cluster.local",
            DNS_TYPE_SRV,
        );
        assert!(handle_dns_packet(&q_bad, &snap, &mut out));
        let (_flags, rcode_bad, ancount_bad) = parse_response_header(&out);
        assert_eq!(rcode_bad, RCODE_NXDOMAIN);
        assert_eq!(ancount_bad, 0);
    }

    #[tokio::test]
    async fn tcp_dns_server_answers_a_and_ptr_queries() {
        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/default/kubernetes".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "kubernetes", "namespace": "default" },
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.0.1",
                    "ports": [{ "name": "https", "protocol": "TCP", "port": 443 }]
                }
            }))
            .unwrap(),
        );
        let dns = DnsServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&reg)).unwrap();
        assert!(dns.has_tcp());
        let addr = dns.local_addr();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = dns
                .serve(async move {
                    let _ = stop_rx.await;
                })
                .await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let q = build_dns_query(0x5001, "kubernetes.default.svc.cluster.local", DNS_TYPE_A);
        stream
            .write_all(&(q.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&q).await.unwrap();
        let mut rlen = [0u8; 2];
        stream.read_exact(&mut rlen).await.unwrap();
        let mut resp = vec![0u8; u16::from_be_bytes(rlen) as usize];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(extract_a_records(&resp), vec![Ipv4Addr::new(10, 96, 0, 1)]);

        let q_ptr = build_dns_query(0x5002, "1.0.96.10.in-addr.arpa", DNS_TYPE_PTR);
        stream
            .write_all(&(q_ptr.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&q_ptr).await.unwrap();
        stream.read_exact(&mut rlen).await.unwrap();
        let mut resp_ptr = vec![0u8; u16::from_be_bytes(rlen) as usize];
        stream.read_exact(&mut resp_ptr).await.unwrap();
        let (_f, rcode, ancount) = parse_response_header(&resp_ptr);
        assert_eq!(rcode, RCODE_NOERROR);
        assert_eq!(ancount, 1);

        let _ = stop_tx.send(());
        let _ = handle.await;
    }

    #[tokio::test]
    async fn ephemeral_dns_bind_always_acquires_tcp_under_parallel_load() {
        let reg = EndpointRegistry::new();
        let mut servers = Vec::with_capacity(32);
        for _ in 0..32 {
            let dns = DnsServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&reg)).unwrap();
            assert!(
                dns.has_tcp(),
                "ephemeral DnsServer::bind must acquire companion TCP listener on {}",
                dns.local_addr()
            );
            servers.push(dns);
        }
    }

    #[test]
    fn resolves_four_label_pod_subdomain_query() {
        let parsed = resolve_service_query("web-0.nginx.default.svc").unwrap();
        assert_eq!(parsed.pod_hostname.as_deref(), Some("web-0"));
        assert_eq!(parsed.service, "nginx");
        assert_eq!(parsed.namespace, "default");
        assert!(parsed.explicit_svc_domain);
    }
}
