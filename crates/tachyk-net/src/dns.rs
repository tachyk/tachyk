use crate::registry::{EndpointRegistry, RegistrySnapshot};
use socket2::{Domain, Protocol, Socket, Type};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_SRV: u16 = 33;
pub const DNS_CLASS_IN: u16 = 1;

const RCODE_NOERROR: u16 = 0;
const RCODE_FORMERR: u16 = 1;
const RCODE_NXDOMAIN: u16 = 3;

const DEFAULT_TTL_SECS: u32 = 5;

/// Parses a single RFC 1035 DNS UDP query and writes the response into `out`.
/// Strictly bounds-checked — never panics on malformed/truncated packets.
pub fn handle_dns_packet(query: &[u8], snap: &RegistrySnapshot, out: &mut Vec<u8>) -> bool {
    out.clear();
    if query.len() < 12 {
        return false;
    }

    let id = u16::from_be_bytes([query[0], query[1]]);
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    let rd = flags & 0x0100;

    if qdcount == 0 {
        write_header(out, id, 0x8400 | rd | RCODE_FORMERR, 0, 0);
        return true;
    }

    let Some((qname, qname_end)) = parse_qname(query, 12) else {
        write_header(out, id, 0x8400 | rd | RCODE_FORMERR, 0, 0);
        return true;
    };
    if qname_end + 4 > query.len() {
        write_header(out, id, 0x8400 | rd | RCODE_FORMERR, 0, 0);
        return true;
    }

    let qtype = u16::from_be_bytes([query[qname_end], query[qname_end + 1]]);
    let qclass = u16::from_be_bytes([query[qname_end + 2], query[qname_end + 3]]);
    let question_slice = &query[12..qname_end + 4];

    if qclass != DNS_CLASS_IN {
        write_header(out, id, 0x8400 | rd | RCODE_NXDOMAIN, 1, 0);
        out.extend_from_slice(question_slice);
        return true;
    }

    // Handle Kubernetes pod IP DNS: <a-b-c-d>.<ns>.pod.(cluster|tachyk).local
    if let Some(pod_ip) = resolve_pod_ip_query(&qname) {
        if qtype == DNS_TYPE_A {
            write_header(out, id, 0x8400 | rd | RCODE_NOERROR, 1, 1);
            out.extend_from_slice(question_slice);
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
            out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&pod_ip.octets());
        } else {
            write_header(out, id, 0x8400 | rd | RCODE_NOERROR, 1, 0);
            out.extend_from_slice(question_slice);
        }
        return true;
    }

    let Some((svc_name, namespace, pod_hostname)) = resolve_service_tuple(&qname) else {
        write_header(out, id, 0x8400 | rd | RCODE_NXDOMAIN, 1, 0);
        out.extend_from_slice(question_slice);
        return true;
    };

    // ExternalName services resolve to CNAME records for A and CNAME queries.
    if pod_hostname.is_none()
        && let Some(ext_target) = snap.get_external_name(&namespace, &svc_name)
    {
        if qtype == DNS_TYPE_A || qtype == DNS_TYPE_CNAME {
            let mut target_wire = Vec::with_capacity(ext_target.len() + 2);
            encode_dns_name(ext_target, &mut target_wire);
            write_header(out, id, 0x8400 | rd | RCODE_NOERROR, 1, 1);
            out.extend_from_slice(question_slice);
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
            out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
            out.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
            out.extend_from_slice(&target_wire);
        } else {
            write_header(out, id, 0x8400 | rd | RCODE_NOERROR, 1, 0);
            out.extend_from_slice(question_slice);
        }
        return true;
    }

    let Some(se) = snap.get_service(&namespace, &svc_name) else {
        write_header(out, id, 0x8400 | rd | RCODE_NXDOMAIN, 1, 0);
        out.extend_from_slice(question_slice);
        return true;
    };

    match qtype {
        DNS_TYPE_A => {
            let mut ips: Vec<Ipv4Addr> = Vec::new();
            if let Some(ref host) = pod_hostname {
                if se.service.is_headless() {
                    let expected_suffix = format!("/{host}");
                    for ep in &se.endpoints {
                        if ep.pod_key.ends_with(&expected_suffix)
                            && let IpAddr::V4(v4) = ep.addr.ip()
                        {
                            ips.push(v4);
                        }
                    }
                }
                if ips.is_empty() {
                    write_header(out, id, 0x8400 | rd | RCODE_NXDOMAIN, 1, 0);
                    out.extend_from_slice(question_slice);
                    return true;
                }
            } else if se.service.is_headless() {
                for ep in &se.endpoints {
                    if let IpAddr::V4(v4) = ep.addr.ip() {
                        ips.push(v4);
                    }
                }
            } else if !se.service.cluster_ip.is_unspecified() {
                ips.push(se.service.cluster_ip);
            }
            write_header(out, id, 0x8400 | rd | RCODE_NOERROR, 1, ips.len() as u16);
            out.extend_from_slice(question_slice);
            for ip in ips {
                // Name pointer to offset 12 (0xC00C)
                out.extend_from_slice(&[0xC0, 0x0C]);
                out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
                out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&ip.octets());
            }
            true
        }
        DNS_TYPE_SRV => {
            let domain = if qname.trim_end_matches('.').ends_with(".cluster.local") {
                "cluster.local"
            } else {
                "tachyk.local"
            };
            let target_fqdn = format!("{}.{}.svc.{domain}", se.service.name, se.service.namespace);
            let mut target_wire = Vec::with_capacity(target_fqdn.len() + 2);
            encode_dns_name(&target_fqdn, &mut target_wire);
            let rdlen = (6 + target_wire.len()) as u16;

            write_header(out, id, 0x8400 | rd | RCODE_NOERROR, 1, 1);
            out.extend_from_slice(question_slice);
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&DNS_TYPE_SRV.to_be_bytes());
            out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            out.extend_from_slice(&DEFAULT_TTL_SECS.to_be_bytes());
            out.extend_from_slice(&rdlen.to_be_bytes());
            // priority=0, weight=100, port=se.service.port
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&100u16.to_be_bytes());
            out.extend_from_slice(&se.service.port.to_be_bytes());
            out.extend_from_slice(&target_wire);
            true
        }
        _ => {
            // Existing name, unsupported QTYPE -> NOERROR with 0 answers (RFC 4074)
            write_header(out, id, 0x8400 | rd | RCODE_NOERROR, 1, 0);
            out.extend_from_slice(question_slice);
            true
        }
    }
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

fn resolve_service_tuple(qname: &str) -> Option<(String, String, Option<String>)> {
    let parts: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
    match parts.as_slice() {
        // _<port>._<proto>.<svc>.<ns>.svc.(cluster|tachyk).local
        [port, proto, svc, ns, "svc", "cluster" | "tachyk", "local"]
            if port.starts_with('_') && proto.starts_with('_') =>
        {
            Some(((*svc).to_string(), (*ns).to_string(), None))
        }
        // <hostname>.<svc>.<ns>.svc.(cluster|tachyk).local (headless pod DNS)
        [host, svc, ns, "svc", "cluster" | "tachyk", "local"] => Some((
            (*svc).to_string(),
            (*ns).to_string(),
            Some((*host).to_string()),
        )),
        // <svc>.<ns>.svc.(cluster|tachyk).local
        [svc, ns, "svc", "cluster" | "tachyk", "local"] => {
            Some(((*svc).to_string(), (*ns).to_string(), None))
        }
        // <svc>.<ns>.svc
        [svc, ns, "svc"] => Some(((*svc).to_string(), (*ns).to_string(), None)),
        // <svc>.<ns>
        [svc, ns] => Some(((*svc).to_string(), (*ns).to_string(), None)),
        // <svc> (default namespace)
        [svc] if !svc.is_empty() => Some(((*svc).to_string(), "default".to_string(), None)),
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

/// Builds a standard RFC 1035 UDP query packet (useful for CLI, tests, and benchmarks).
pub fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    write_header(&mut buf, id, 0x0100, 1, 0);
    encode_dns_name(name, &mut buf);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    buf
}

fn bind_udp_socket(addr: SocketAddr, reuseport: bool) -> io::Result<(UdpSocket, bool)> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    let rp = if reuseport {
        sock.set_reuse_port(true).is_ok()
    } else {
        false
    };
    #[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
    let rp = {
        let _ = reuseport;
        false
    };
    let _ = sock.set_recv_buffer_size(512 * 1024);
    let _ = sock.set_send_buffer_size(512 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok((UdpSocket::from_std(std_sock)?, rp))
}

pub struct DnsServer {
    sockets: Vec<UdpSocket>,
    local_addr: SocketAddr,
    registry: Arc<EndpointRegistry>,
}

impl DnsServer {
    pub fn bind(addr: SocketAddr, registry: Arc<EndpointRegistry>) -> io::Result<Self> {
        let (first, rp) = bind_udp_socket(addr, true)?;
        let bound = first.local_addr()?;
        let mut sockets = vec![first];
        if rp && addr.port() != 0 {
            let workers = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1)
                .clamp(2, 4);
            for _ in 1..workers {
                if let Ok((extra, _)) = bind_udp_socket(bound, true) {
                    sockets.push(extra);
                }
            }
        }
        Ok(Self {
            sockets,
            local_addr: bound,
            registry,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn worker_count(&self) -> usize {
        self.sockets.len()
    }

    pub async fn serve<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()>,
    {
        let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
        let mut tasks = Vec::with_capacity(self.sockets.len());
        for sock in self.sockets {
            let reg = Arc::clone(&self.registry);
            let mut stop_rx = stop_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                let mut rx_buf = [0u8; 512];
                let mut tx_buf = Vec::with_capacity(512);
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.recv() => break,
                        res = sock.recv_from(&mut rx_buf) => {
                            if let Ok((n, peer)) = res {
                                let snap = reg.snapshot();
                                if handle_dns_packet(&rx_buf[..n], &snap, &mut tx_buf) {
                                    let _ = sock.send_to(&tx_buf, peer).await;
                                }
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
