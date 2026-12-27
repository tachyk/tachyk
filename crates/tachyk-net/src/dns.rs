use crate::registry::{EndpointRegistry, RegistrySnapshot, ServiceEndpoints};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_PTR: u16 = 12;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_SRV: u16 = 33;
pub const DNS_TYPE_ANY: u16 = 255;
pub const DNS_CLASS_IN: u16 = 1;

const RCODE_NOERROR: u16 = 0;
const RCODE_FORMERR: u16 = 1;
const RCODE_NXDOMAIN: u16 = 3;

const DEFAULT_TTL_SECS: u32 = 5;
const MAX_CNAME_DEPTH: usize = 8;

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

/// Parses a single RFC 1035 DNS query and writes the response into `out`.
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
    out.clear();
    if query.len() < 12 {
        return DnsOutcome::Drop;
    }

    let id = u16::from_be_bytes([query[0], query[1]]);
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    let rd = flags & 0x0100;
    let ra = if rd != 0 { 0x0080 } else { 0 };
    let base_flags = 0x8400 | rd | ra;

    if qdcount == 0 {
        write_header(out, id, base_flags | RCODE_FORMERR, 0, 0);
        return DnsOutcome::Answered;
    }

    let Some((qname, qname_end)) = parse_qname(query, 12) else {
        write_header(out, id, base_flags | RCODE_FORMERR, 0, 0);
        return DnsOutcome::Answered;
    };
    if qname_end + 4 > query.len() {
        write_header(out, id, base_flags | RCODE_FORMERR, 0, 0);
        return DnsOutcome::Answered;
    }

    let qtype = u16::from_be_bytes([query[qname_end], query[qname_end + 1]]);
    let qclass = u16::from_be_bytes([query[qname_end + 2], query[qname_end + 3]]);
    let question_slice = &query[12..qname_end + 4];

    if qclass != DNS_CLASS_IN {
        write_header(out, id, base_flags | RCODE_NXDOMAIN, 1, 0);
        out.extend_from_slice(question_slice);
        return DnsOutcome::Answered;
    }

    // 1. Reverse DNS PTR lookups: <d>.<c>.<b>.<a>.in-addr.arpa
    if let Some(rev_ip) = parse_in_addr_arpa(&qname) {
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
                let mut target_wire = Vec::with_capacity(target.len() + 2);
                encode_dns_name(&target, &mut target_wire);
                write_header(out, id, base_flags | RCODE_NOERROR, 1, 1);
                out.extend_from_slice(question_slice);
                out.extend_from_slice(&[0xC0, 0x0C]);
                out.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
                out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
                out.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
                out.extend_from_slice(&target_wire);
                return DnsOutcome::Answered;
            }
        } else if snap.lookup_cluster_ip(rev_ip).is_some() || snap.lookup_pod_ip(rev_ip).is_some() {
            write_header(out, id, base_flags | RCODE_NOERROR, 1, 0);
            out.extend_from_slice(question_slice);
            return DnsOutcome::Answered;
        }
        write_header(out, id, base_flags | RCODE_NXDOMAIN, 1, 0);
        out.extend_from_slice(question_slice);
        return DnsOutcome::NeedsUpstream { cname_target: None };
    }

    // 2. Kubernetes pod IP DNS: <a-b-c-d>.<ns>.pod.(cluster|tachyk).local
    if let Some(pod_ip) = resolve_pod_ip_query(&qname) {
        if qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY {
            write_header(out, id, base_flags | RCODE_NOERROR, 1, 1);
            out.extend_from_slice(question_slice);
            write_a_record_ptr(out, pod_ip);
        } else {
            write_header(out, id, base_flags | RCODE_NOERROR, 1, 0);
            out.extend_from_slice(question_slice);
        }
        return DnsOutcome::Answered;
    }

    // 3. Parse cluster service / SRV / headless-pod query
    let Some(parsed) = resolve_service_query(&qname) else {
        write_header(out, id, base_flags | RCODE_NXDOMAIN, 1, 0);
        out.extend_from_slice(question_slice);
        return if is_cluster_domain(&qname) {
            DnsOutcome::Answered
        } else {
            DnsOutcome::NeedsUpstream { cname_target: None }
        };
    };

    // 4. ExternalName services -> CNAME (+ internal recursive chase for A/ANY)
    if parsed.pod_hostname.is_none()
        && parsed.srv_port.is_none()
        && let Some(ext_target) = snap.get_external_name(&parsed.namespace, &parsed.service)
    {
        if qtype == DNS_TYPE_CNAME {
            let mut target_wire = Vec::with_capacity(ext_target.len() + 2);
            encode_dns_name(ext_target, &mut target_wire);
            write_header(out, id, base_flags | RCODE_NOERROR, 1, 1);
            out.extend_from_slice(question_slice);
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
            out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
            out.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
            out.extend_from_slice(&target_wire);
            return DnsOutcome::Answered;
        }
        if qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY {
            let mut answers: Vec<Vec<u8>> = Vec::new();
            let mut visited: HashSet<String> = HashSet::new();
            visited.insert(qname.clone());

            let mut cur_owner_is_qname = true;
            let mut cur_owner = qname.clone();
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

                // Try resolving `cur_target` inside cluster registry
                if let Some(pod_ip) = resolve_pod_ip_query(&cur_target) {
                    answers.push(build_a_record_named(&cur_target, pod_ip));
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
                        let ips = resolve_service_a_ips(
                            snap,
                            &target_se,
                            &next_q.namespace,
                            &next_q.service,
                            next_q.pod_hostname.as_deref(),
                        );
                        for ip in ips {
                            answers.push(build_a_record_named(&cur_target, ip));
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

            write_header(out, id, base_flags | RCODE_NOERROR, 1, answers.len() as u16);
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
        write_header(out, id, base_flags | RCODE_NOERROR, 1, 0);
        out.extend_from_slice(question_slice);
        return DnsOutcome::Answered;
    }

    // 5. Lookup Service (or subdomain-only pod record)
    let maybe_se = snap.get_service(&parsed.namespace, &parsed.service);
    if maybe_se.is_none() {
        // Even if no Service is registered yet, allow <hostname>.<subdomain>.<ns>.svc.cluster.local
        // when a Ready pod declares spec.hostname + spec.subdomain.
        if let Some(ref host) = parsed.pod_hostname
            && (qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY)
        {
            let ips =
                lookup_subdomain_host_ips(snap, &parsed.namespace, &parsed.service, host, false);
            if !ips.is_empty() {
                write_header(out, id, base_flags | RCODE_NOERROR, 1, ips.len() as u16);
                out.extend_from_slice(question_slice);
                for ip in ips {
                    write_a_record_ptr(out, ip);
                }
                return DnsOutcome::Answered;
            }
        }
        write_header(out, id, base_flags | RCODE_NXDOMAIN, 1, 0);
        out.extend_from_slice(question_slice);
        return if is_cluster_domain(&qname) || parsed.explicit_svc_domain {
            DnsOutcome::Answered
        } else {
            DnsOutcome::NeedsUpstream { cname_target: None }
        };
    }

    let se = maybe_se.expect("checked is_some");
    match qtype {
        DNS_TYPE_A => {
            if parsed.srv_port.is_some() {
                write_header(out, id, base_flags | RCODE_NOERROR, 1, 0);
                out.extend_from_slice(question_slice);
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
                write_header(out, id, base_flags | RCODE_NXDOMAIN, 1, 0);
                out.extend_from_slice(question_slice);
                return DnsOutcome::Answered;
            }
            write_header(out, id, base_flags | RCODE_NOERROR, 1, ips.len() as u16);
            out.extend_from_slice(question_slice);
            for ip in ips {
                write_a_record_ptr(out, ip);
            }
            DnsOutcome::Answered
        }
        DNS_TYPE_SRV => {
            let domain = if qname.trim_end_matches('.').ends_with(".tachyk.local") {
                "tachyk.local"
            } else {
                "cluster.local"
            };
            let records = build_srv_records(snap, &se, &parsed, domain);
            if records.is_empty() && parsed.srv_port.is_some() {
                write_header(out, id, base_flags | RCODE_NXDOMAIN, 1, 0);
                out.extend_from_slice(question_slice);
                return DnsOutcome::Answered;
            }
            write_header(out, id, base_flags | RCODE_NOERROR, 1, records.len() as u16);
            out.extend_from_slice(question_slice);
            for (port, target_fqdn) in records {
                let mut target_wire = Vec::with_capacity(target_fqdn.len() + 2);
                encode_dns_name(&target_fqdn, &mut target_wire);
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
            DnsOutcome::Answered
        }
        _ => {
            // Existing name, unsupported QTYPE (e.g. AAAA) -> NOERROR with 0 answers (RFC 4074)
            write_header(out, id, base_flags | RCODE_NOERROR, 1, 0);
            out.extend_from_slice(question_slice);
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
        if se.service.is_headless() {
            let expected_suffix = format!("/{host}");
            for ep in &se.endpoints {
                if let IpAddr::V4(v4) = ep.addr.ip() {
                    let dashed = format!(
                        "{}-{}-{}-{}",
                        v4.octets()[0],
                        v4.octets()[1],
                        v4.octets()[2],
                        v4.octets()[3]
                    );
                    if ep.pod_key.ends_with(&expected_suffix) || dashed == host {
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
        // Also check pods declaring spec.subdomain == svc_name and spec.hostname == host
        for ip in lookup_subdomain_host_ips(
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
    } else if se.service.is_headless() {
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

fn lookup_subdomain_host_ips(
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
        if matches && !ips.contains(&rec.ip) {
            ips.push(rec.ip);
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
    if se.service.is_headless() {
        for pe in matched_ports {
            let eps = if pe.endpoints.is_empty() {
                &se.endpoints
            } else {
                &pe.endpoints
            };
            for ep in eps {
                if let IpAddr::V4(v4) = ep.addr.ip() {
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
                        .or_else(|| snap.lookup_pod_ip(v4).and_then(|r| r.hostname.clone()))
                        .unwrap_or_else(|| {
                            let o = v4.octets();
                            format!("{}-{}-{}-{}", o[0], o[1], o[2], o[3])
                        });
                    let fqdn = format!(
                        "{host_label}.{}.{}.svc.{domain}",
                        se.service.name, se.service.namespace
                    );
                    out.push((ep.addr.port(), fqdn));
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

fn write_a_record_ptr(out: &mut Vec<u8>, ip: Ipv4Addr) {
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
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

fn write_header(out: &mut Vec<u8>, id: u16, flags: u16, qdcount: u16, ancount: u16) {
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // nscount
    out.extend_from_slice(&0u16.to_be_bytes()); // arcount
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

fn is_cluster_domain(qname: &str) -> bool {
    let q = qname.trim_end_matches('.');
    q == "cluster.local"
        || q.ends_with(".cluster.local")
        || q == "tachyk.local"
        || q.ends_with(".tachyk.local")
}

fn resolve_pod_ip_query(qname: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
    let dashed = match parts.as_slice() {
        [ip, _ns, "pod", "cluster", "local"]
        | [ip, _ns, "pod", "tachyk", "local"]
        | [ip, _ns, "pod"] => *ip,
        _ => return None,
    };
    let octets: Vec<u8> = dashed
        .split('-')
        .map(|s| s.parse::<u8>().ok())
        .collect::<Option<Vec<_>>>()?;
    if octets.len() == 4 {
        Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
    } else {
        None
    }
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
    write_header(&mut buf, id, 0x0100, 1, 0);
    encode_dns_name(name, &mut buf);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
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

fn parse_upstream_dns_from_resolv(raw: &str, allow_stub_loopback: bool) -> Option<SocketAddr> {
    for line in raw.lines() {
        if let Some(rest) = line.trim().strip_prefix("nameserver ") {
            let Some(ip_str) = rest.split_whitespace().next() else {
                continue;
            };
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                if !ip.is_loopback() {
                    return Some(SocketAddr::new(ip, 53));
                }
                if allow_stub_loopback
                    && ip != IpAddr::V4(Ipv4Addr::LOCALHOST)
                    && ip != IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                {
                    return Some(SocketAddr::new(ip, 53));
                }
            }
        }
    }
    None
}

/// Discovers the first usable upstream nameserver from host resolver files.
/// Prefers non-loopback entries from `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf`,
/// falling back to a systemd-resolved stub address (e.g. `127.0.0.53:53`) when only stub entries exist.
pub fn discover_upstream_dns() -> Option<SocketAddr> {
    let etc_raw = std::fs::read_to_string("/etc/resolv.conf").ok();
    if let Some(ref raw) = etc_raw
        && let Some(addr) = parse_upstream_dns_from_resolv(raw, false)
    {
        return Some(addr);
    }
    if let Ok(systemd_raw) = std::fs::read_to_string("/run/systemd/resolve/resolv.conf")
        && let Some(addr) = parse_upstream_dns_from_resolv(&systemd_raw, false)
    {
        return Some(addr);
    }
    if let Some(ref raw) = etc_raw
        && let Some(addr) = parse_upstream_dns_from_resolv(raw, true)
    {
        return Some(addr);
    }
    None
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

/// Resolves a DNS query against the in-memory `RegistrySnapshot`, falling back to `upstream`
/// for non-cluster domains when configured.
async fn resolve_with_upstream(
    query: &[u8],
    snap: &RegistrySnapshot,
    upstream: Option<SocketAddr>,
    tx_buf: &mut Vec<u8>,
) -> bool {
    match handle_dns_packet_ex(query, snap, tx_buf) {
        DnsOutcome::Answered => true,
        DnsOutcome::Drop => false,
        DnsOutcome::NeedsUpstream { cname_target } => {
            if let Some(up) = upstream {
                if let Some(target) = cname_target {
                    // Chase ExternalName CNAME target upstream and append A answers if any.
                    let sub_q = build_dns_query(0x7A7A, &target, DNS_TYPE_A);
                    if let Some(up_resp) = forward_udp_upstream(up, &sub_q).await {
                        let extra_ips = extract_a_records(&up_resp);
                        if !extra_ips.is_empty() && tx_buf.len() >= 12 {
                            let cur_ancount = u16::from_be_bytes([tx_buf[6], tx_buf[7]]);
                            let new_ancount = cur_ancount.saturating_add(extra_ips.len() as u16);
                            tx_buf[6..8].copy_from_slice(&new_ancount.to_be_bytes());
                            for ip in extra_ips {
                                tx_buf.extend_from_slice(&build_a_record_named(&target, ip));
                            }
                        }
                    }
                } else if let Some(up_resp) = forward_udp_upstream(up, query).await {
                    tx_buf.clear();
                    tx_buf.extend_from_slice(&up_resp);
                }
            }
            !tx_buf.is_empty()
        }
    }
}

/// Extracts IPv4 A record addresses from a DNS response packet (used when chasing external CNAMEs).
fn extract_a_records(pkt: &[u8]) -> Vec<Ipv4Addr> {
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
    upstream: Option<SocketAddr>,
) {
    let _ = stream.set_nodelay(true);
    let mut tx_buf = Vec::with_capacity(512);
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
        if resolve_with_upstream(&qbuf, &snap, upstream, &mut tx_buf).await
            && tx_buf.len() <= u16::MAX as usize
        {
            let rlen = (tx_buf.len() as u16).to_be_bytes();
            if stream.write_all(&rlen).await.is_err() || stream.write_all(&tx_buf).await.is_err() {
                break;
            }
        }
    }
}

/// Zero-allocation-hot-path in-memory Kubernetes DNS server (UDP + TCP, SO_REUSEPORT).
pub struct DnsServer {
    sockets: Vec<Arc<UdpSocket>>,
    tcp_listener: Option<TcpListener>,
    local_addr: SocketAddr,
    registry: Arc<EndpointRegistry>,
    upstream: Option<SocketAddr>,
}

impl DnsServer {
    pub fn bind(addr: SocketAddr, registry: Arc<EndpointRegistry>) -> io::Result<Self> {
        Self::bind_with_upstream(addr, registry, None)
    }

    pub fn bind_with_upstream(
        addr: SocketAddr,
        registry: Arc<EndpointRegistry>,
        upstream: Option<SocketAddr>,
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
            upstream,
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

    pub async fn serve<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()>,
    {
        let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
        let mut tasks = Vec::with_capacity(self.sockets.len() + 1);

        for sock in self.sockets {
            let reg = Arc::clone(&self.registry);
            let upstream = self.upstream;
            let mut stop_rx = stop_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                let mut rx_buf = [0u8; 1500];
                let mut tx_buf = Vec::with_capacity(512);
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.recv() => break,
                        res = sock.recv_from(&mut rx_buf) => {
                            if let Ok((n, peer)) = res {
                                let snap = reg.snapshot();
                                if resolve_with_upstream(&rx_buf[..n], &snap, upstream, &mut tx_buf).await {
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
            let upstream = self.upstream;
            let mut stop_rx = stop_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.recv() => break,
                        res = listener.accept() => {
                            if let Ok((stream, _peer)) = res {
                                let reg_c = Arc::clone(&reg);
                                tokio::spawn(handle_tcp_dns_client(stream, reg_c, upstream));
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
        let stub_only = "# systemd-resolved
nameserver 127.0.0.53
options edns0 trust-ad
";
        assert_eq!(parse_upstream_dns_from_resolv(stub_only, false), None);
        assert_eq!(
            parse_upstream_dns_from_resolv(stub_only, true),
            Some("127.0.0.53:53".parse().unwrap())
        );

        let localhost_only = "nameserver 127.0.0.1
";
        assert_eq!(parse_upstream_dns_from_resolv(localhost_only, true), None);

        let mixed = "nameserver 127.0.0.53
nameserver 1.1.1.1
";
        assert_eq!(
            parse_upstream_dns_from_resolv(mixed, false),
            Some("1.1.1.1:53".parse().unwrap())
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
        // Verify port 5353 (0x14E9) is encoded in the SRV RDATA
        assert!(out.windows(2).any(|w| w == 5353u16.to_be_bytes()));

        // Nonexistent named port -> NXDOMAIN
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

        // Second pipelined TCP query: PTR for 10.96.0.1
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
