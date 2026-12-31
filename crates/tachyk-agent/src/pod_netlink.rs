//! Minimal pure-Rust rtnetlink and named network namespace helpers for per-pod
//! network setup. Replaces spawning `ip` for link, address, route, and netns
//! operations on the pod startup path.
//!
//! Every request waits for the kernel acknowledgement, so errors are reported
//! exactly like a failing `ip` invocation.

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const NLMSG_HDRLEN: usize = 16;
const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTMSG_LEN: usize = 12;
const NDMSG_LEN: usize = 12;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_ROOT: u16 = 0x100;
const NLM_F_MATCH: u16 = 0x200;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_MASTER: u16 = 10;
const IFLA_PROTINFO: u16 = 12;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;
const IFLA_BRPORT_MODE: u16 = 4;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NUD_REACHABLE: u16 = 0x02;
const RTN_UNICAST: u8 = 1;

const IFF_UP: u32 = 0x1;
const NLA_F_NESTED: u16 = 0x8000;

const NETNS_DIR: &str = "/var/run/netns";

fn align(len: usize) -> usize {
    (len + 3) & !3
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))
}

fn last_err() -> io::Error {
    io::Error::last_os_error()
}

/// An rtnetlink socket bound to the network namespace of the calling thread.
pub struct Nl {
    fd: OwnedFd,
    seq: u32,
}

impl Nl {
    pub fn open() -> io::Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(last_err());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(last_err());
        }
        let tv = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(Self { fd, seq: 1 })
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn send(&self, msg: &[u8]) -> io::Result<()> {
        let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast::<libc::c_void>(),
                msg.len(),
                0,
                (&raw const dst).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(last_err());
        }
        Ok(())
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n < 0 {
                let e = last_err();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            return Ok(n as usize);
        }
    }

    /// Sends a request and waits for its ACK. `Ok(false)` is returned when the
    /// kernel reports one of the errno values in `tolerate`.
    fn request_tolerant(
        &mut self,
        mut msg: Vec<u8>,
        kind: u16,
        flags: u16,
        tolerate: &[i32],
    ) -> io::Result<bool> {
        let seq = self.next_seq();
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        msg[4..6].copy_from_slice(&kind.to_ne_bytes());
        msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | flags).to_ne_bytes());
        msg[8..12].copy_from_slice(&seq.to_ne_bytes());
        self.send(&msg)?;
        let mut buf = vec![0u8; 65536];
        loop {
            let n = self.recv(&mut buf)?;
            let mut off = 0;
            while off + NLMSG_HDRLEN <= n {
                let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let mtype = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                if mlen < NLMSG_HDRLEN || off + mlen > n {
                    break;
                }
                if mtype == NLMSG_ERROR && mseq == seq {
                    let errno = i32::from_ne_bytes(
                        buf[off + NLMSG_HDRLEN..off + NLMSG_HDRLEN + 4]
                            .try_into()
                            .unwrap(),
                    );
                    if errno == 0 {
                        return Ok(true);
                    }
                    if tolerate.contains(&(-errno)) {
                        return Ok(false);
                    }
                    return Err(io::Error::from_raw_os_error(-errno));
                }
                off += align(mlen);
            }
        }
    }

    fn request(&mut self, msg: Vec<u8>, kind: u16, flags: u16) -> io::Result<()> {
        self.request_tolerant(msg, kind, flags, &[]).map(|_| ())
    }

    pub fn link_index(&self, name: &str) -> io::Result<u32> {
        let c = cstr(name)?;
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if idx == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("link {name} not found"),
            ));
        }
        Ok(idx)
    }

    fn ifinfo(index: i32) -> Vec<u8> {
        let mut msg = vec![0u8; NLMSG_HDRLEN + IFINFOMSG_LEN];
        msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&index.to_ne_bytes());
        msg
    }

    /// Creates a bridge. Returns `Ok(false)` if it already exists.
    pub fn add_bridge(&mut self, name: &str) -> io::Result<bool> {
        let mut msg = Self::ifinfo(0);
        push_str(&mut msg, IFLA_IFNAME, name);
        let nest = start_nest(&mut msg, IFLA_LINKINFO);
        push_str(&mut msg, IFLA_INFO_KIND, "bridge");
        end_nest(&mut msg, nest);
        self.request_tolerant(msg, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &[libc::EEXIST])
    }

    /// Creates a veth pair.
    pub fn add_veth(&mut self, host: &str, peer: &str) -> io::Result<()> {
        self.add_veth_in_netns(host, peer, None)
    }

    /// Creates a veth pair and, when `peer_netns_fd` is set, creates the peer
    /// directly inside that network namespace. Moving an existing veth peer into
    /// a namespace is much slower on this kernel than creating it there.
    pub fn add_veth_in_netns(
        &mut self,
        host: &str,
        peer: &str,
        peer_netns_fd: Option<i32>,
    ) -> io::Result<()> {
        let mut msg = Self::ifinfo(0);
        push_str(&mut msg, IFLA_IFNAME, host);
        let li = start_nest(&mut msg, IFLA_LINKINFO);
        push_str(&mut msg, IFLA_INFO_KIND, "veth");
        let data = start_nest(&mut msg, IFLA_INFO_DATA);
        let peer_start = msg.len();
        // VETH_INFO_PEER contains a full ifinfomsg followed by the peer attributes.
        msg.extend_from_slice(&[0u8; 4]); // nla header placeholder
        msg.extend_from_slice(&[0u8; IFINFOMSG_LEN]);
        push_str(&mut msg, IFLA_IFNAME, peer);
        if let Some(fd) = peer_netns_fd {
            push_u32(&mut msg, IFLA_NET_NS_FD, fd as u32);
        }
        let peer_len = (msg.len() - peer_start) as u16;
        msg[peer_start..peer_start + 2].copy_from_slice(&peer_len.to_ne_bytes());
        msg[peer_start + 2..peer_start + 4].copy_from_slice(&VETH_INFO_PEER.to_ne_bytes());
        end_nest(&mut msg, data);
        end_nest(&mut msg, li);
        self.request(msg, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL)
    }

    pub fn del_link(&mut self, name: &str) -> io::Result<bool> {
        let idx = match self.link_index(name) {
            Ok(i) => i,
            Err(_) => return Ok(false),
        };
        let msg = Self::ifinfo(idx as i32);
        self.request_tolerant(msg, RTM_DELLINK, 0, &[libc::ENODEV, libc::ENOENT])
    }

    pub fn set_master(&mut self, link: &str, master: &str) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let midx = self.link_index(master)?;
        let mut msg = Self::ifinfo(idx as i32);
        push_u32(&mut msg, IFLA_MASTER, midx);
        self.request(msg, RTM_NEWLINK, 0)
    }

    pub fn set_mtu(&mut self, link: &str, mtu: u32) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let mut msg = Self::ifinfo(idx as i32);
        push_u32(&mut msg, IFLA_MTU, mtu);
        self.request(msg, RTM_NEWLINK, 0)
    }

    pub fn set_up(&mut self, link: &str) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let mut msg = Self::ifinfo(idx as i32);
        msg[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12].copy_from_slice(&IFF_UP.to_ne_bytes());
        msg[NLMSG_HDRLEN + 12..NLMSG_HDRLEN + 16].copy_from_slice(&IFF_UP.to_ne_bytes());
        self.request(msg, RTM_NEWLINK, 0)
    }

    /// Enables hairpin mode on a bridge port (equivalent to
    /// `ip link set <link> type bridge_slave hairpin on`).
    pub fn set_hairpin(&mut self, link: &str) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let mut msg = Self::ifinfo(idx as i32);
        let nest = start_nest(&mut msg, IFLA_PROTINFO | NLA_F_NESTED);
        push_u8(&mut msg, IFLA_BRPORT_MODE, 1);
        end_nest(&mut msg, nest);
        self.request(msg, RTM_NEWLINK, 0)
    }

    pub fn set_netns_fd(&mut self, link: &str, ns_fd: i32) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let mut msg = Self::ifinfo(idx as i32);
        push_u32(&mut msg, IFLA_NET_NS_FD, ns_fd as u32);
        self.request(msg, RTM_NEWLINK, 0)
    }

    pub fn rename(&mut self, link: &str, new_name: &str) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let mut msg = Self::ifinfo(idx as i32);
        push_str(&mut msg, IFLA_IFNAME, new_name);
        self.request(msg, RTM_NEWLINK, 0)
    }

    pub fn add_addr_v4(&mut self, link: &str, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let mut msg = vec![0u8; NLMSG_HDRLEN + IFADDRMSG_LEN];
        msg[NLMSG_HDRLEN] = libc::AF_INET as u8;
        msg[NLMSG_HDRLEN + 1] = prefix;
        msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&idx.to_ne_bytes());
        push_bytes(&mut msg, IFA_LOCAL, &addr.octets());
        push_bytes(&mut msg, IFA_ADDRESS, &addr.octets());
        self.request_tolerant(msg, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &[libc::EEXIST])?;
        Ok(())
    }

    /// Lists IPv4 addresses of `link` as `(addr, prefix)`.
    pub fn list_addrs_v4(&mut self, link: &str) -> io::Result<Vec<(Ipv4Addr, u8)>> {
        let want = self.link_index(link)?;
        let seq = self.next_seq();
        let mut msg = vec![0u8; NLMSG_HDRLEN + IFADDRMSG_LEN];
        msg[NLMSG_HDRLEN] = libc::AF_INET as u8;
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        msg[4..6].copy_from_slice(&RTM_GETADDR.to_ne_bytes());
        msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        msg[8..12].copy_from_slice(&seq.to_ne_bytes());
        self.send(&msg)?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 65536];
        'outer: loop {
            let n = self.recv(&mut buf)?;
            let mut off = 0;
            while off + NLMSG_HDRLEN <= n {
                let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let mtype = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                if mlen < NLMSG_HDRLEN || off + mlen > n {
                    break;
                }
                if mtype == NLMSG_DONE {
                    break 'outer;
                }
                if mtype == NLMSG_ERROR {
                    let errno = i32::from_ne_bytes(
                        buf[off + NLMSG_HDRLEN..off + NLMSG_HDRLEN + 4]
                            .try_into()
                            .unwrap(),
                    );
                    if errno != 0 {
                        return Err(io::Error::from_raw_os_error(-errno));
                    }
                    break 'outer;
                }
                if mtype == RTM_NEWADDR && mlen >= NLMSG_HDRLEN + IFADDRMSG_LEN {
                    let base = off + NLMSG_HDRLEN;
                    let family = buf[base];
                    let prefix = buf[base + 1];
                    let idx = u32::from_ne_bytes(buf[base + 4..base + 8].try_into().unwrap());
                    if family == libc::AF_INET as u8 && idx == want {
                        let mut local = None;
                        let mut addr = None;
                        parse_attrs(&buf[base + IFADDRMSG_LEN..off + mlen], |t, p| {
                            if p.len() == 4 {
                                let ip = Ipv4Addr::new(p[0], p[1], p[2], p[3]);
                                if t == IFA_LOCAL {
                                    local = Some(ip);
                                } else if t == IFA_ADDRESS {
                                    addr = Some(ip);
                                }
                            }
                        });
                        if let Some(ip) = local.or(addr) {
                            out.push((ip, prefix));
                        }
                    }
                }
                off += align(mlen);
            }
        }
        Ok(out)
    }

    pub fn del_addr_v4(&mut self, link: &str, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let mut msg = vec![0u8; NLMSG_HDRLEN + IFADDRMSG_LEN];
        msg[NLMSG_HDRLEN] = libc::AF_INET as u8;
        msg[NLMSG_HDRLEN + 1] = prefix;
        msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&idx.to_ne_bytes());
        push_bytes(&mut msg, IFA_LOCAL, &addr.octets());
        self.request_tolerant(msg, 21, 0, &[libc::EADDRNOTAVAIL])?;
        Ok(())
    }

    /// Replaces the IPv4 default route via `gateway` on `link`.
    pub fn replace_default_route_v4(&mut self, link: &str, gateway: Ipv4Addr) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let mut msg = vec![0u8; NLMSG_HDRLEN + RTMSG_LEN];
        msg[NLMSG_HDRLEN] = libc::AF_INET as u8;
        msg[NLMSG_HDRLEN + 4] = 254; // RT_TABLE_MAIN
        msg[NLMSG_HDRLEN + 5] = 4; // RTPROT_STATIC
        msg[NLMSG_HDRLEN + 7] = RTN_UNICAST;
        push_u32(&mut msg, RTA_OIF, idx);
        push_bytes(&mut msg, RTA_GATEWAY, &gateway.octets());
        self.request(msg, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE)
    }

    /// Reads the 6-byte hardware MAC address of `link` in the socket's network namespace.
    pub fn get_link_mac(&mut self, link: &str) -> io::Result<[u8; 6]> {
        let idx = self.link_index(link)?;
        let seq = self.next_seq();
        let mut msg = Self::ifinfo(idx as i32);
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        msg[4..6].copy_from_slice(&RTM_GETLINK.to_ne_bytes());
        msg[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        msg[8..12].copy_from_slice(&seq.to_ne_bytes());
        self.send(&msg)?;
        let mut buf = vec![0u8; 16384];
        let n = self.recv(&mut buf)?;
        let mut off = 0;
        while off + NLMSG_HDRLEN <= n {
            let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let mtype = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if mlen < NLMSG_HDRLEN || off + mlen > n {
                break;
            }
            if mtype == NLMSG_ERROR {
                let errno = i32::from_ne_bytes(
                    buf[off + NLMSG_HDRLEN..off + NLMSG_HDRLEN + 4]
                        .try_into()
                        .unwrap(),
                );
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(-errno));
                }
            }
            if mtype == RTM_NEWLINK && mlen >= NLMSG_HDRLEN + IFINFOMSG_LEN {
                let mut mac: Option<[u8; 6]> = None;
                parse_attrs(
                    &buf[off + NLMSG_HDRLEN + IFINFOMSG_LEN..off + mlen],
                    |k, v| {
                        if k == IFLA_ADDRESS && v.len() == 6 {
                            mac = Some([v[0], v[1], v[2], v[3], v[4], v[5]]);
                        }
                    },
                );
                if let Some(m) = mac {
                    return Ok(m);
                }
            }
            off += align(mlen);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no MAC address found for link {link}"),
        ))
    }

    /// Replaces the IPv4 ARP neighbor entry for `addr` on `link` with `mac` (`NUD_REACHABLE`).
    pub fn replace_neigh_v4(&mut self, link: &str, addr: Ipv4Addr, mac: [u8; 6]) -> io::Result<()> {
        let idx = self.link_index(link)?;
        let mut msg = vec![0u8; NLMSG_HDRLEN + NDMSG_LEN];
        msg[NLMSG_HDRLEN] = libc::AF_INET as u8;
        msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&(idx as i32).to_ne_bytes());
        msg[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 10].copy_from_slice(&NUD_REACHABLE.to_ne_bytes());
        msg[NLMSG_HDRLEN + 11] = RTN_UNICAST;
        push_bytes(&mut msg, NDA_DST, &addr.octets());
        push_bytes(&mut msg, NDA_LLADDR, &mac);
        self.request(msg, RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE)
    }

    /// Removes any IPv4 ARP neighbor entry for `addr` on `link`.
    pub fn del_neigh_v4(&mut self, link: &str, addr: Ipv4Addr) -> io::Result<bool> {
        let idx = match self.link_index(link) {
            Ok(i) => i,
            Err(_) => return Ok(false),
        };
        let mut msg = vec![0u8; NLMSG_HDRLEN + NDMSG_LEN];
        msg[NLMSG_HDRLEN] = libc::AF_INET as u8;
        msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&(idx as i32).to_ne_bytes());
        push_bytes(&mut msg, NDA_DST, &addr.octets());
        self.request_tolerant(msg, RTM_DELNEIGH, 0, &[libc::ENOENT, libc::ENODEV])
    }
}

fn push_bytes(msg: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    msg.extend_from_slice(&(len as u16).to_ne_bytes());
    msg.extend_from_slice(&kind.to_ne_bytes());
    msg.extend_from_slice(payload);
    msg.resize(msg.len() + (align(len) - len), 0);
}

fn push_str(msg: &mut Vec<u8>, kind: u16, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    push_bytes(msg, kind, &b);
}

fn push_u32(msg: &mut Vec<u8>, kind: u16, v: u32) {
    push_bytes(msg, kind, &v.to_ne_bytes());
}

fn push_u8(msg: &mut Vec<u8>, kind: u16, v: u8) {
    push_bytes(msg, kind, &[v]);
}

fn start_nest(msg: &mut Vec<u8>, kind: u16) -> usize {
    let start = msg.len();
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&kind.to_ne_bytes());
    start
}

fn end_nest(msg: &mut [u8], start: usize) {
    let len = (msg.len() - start) as u16;
    msg[start..start + 2].copy_from_slice(&len.to_ne_bytes());
}

fn parse_attrs(mut slice: &[u8], mut f: impl FnMut(u16, &[u8])) {
    while slice.len() >= 4 {
        let len = u16::from_ne_bytes([slice[0], slice[1]]) as usize;
        let kind = u16::from_ne_bytes([slice[2], slice[3]]) & 0x3fff;
        if len < 4 || len > slice.len() {
            break;
        }
        f(kind, &slice[4..len]);
        let step = align(len);
        if step == 0 || step > slice.len() {
            break;
        }
        slice = &slice[step..];
    }
}

pub fn netns_path(name: &str) -> PathBuf {
    Path::new(NETNS_DIR).join(name)
}

pub fn netns_exists(name: &str) -> bool {
    netns_path(name).exists()
}

pub fn link_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

/// Creates a named network namespace, equivalent to `ip netns add <name>`.
///
/// A short-lived child process calls `unshare(CLONE_NEWNET)` and stays alive
/// until the parent bind-mounts its namespace file under `/var/run/netns`, so
/// the caller's own network namespace is never changed.
pub fn netns_add(name: &str) -> io::Result<()> {
    std::fs::create_dir_all(NETNS_DIR)?;
    let path = netns_path(name);
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(last_err());
    }
    unsafe { libc::close(fd) };

    let mut pipe = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        let e = last_err();
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let e = last_err();
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    if pid == 0 {
        unsafe {
            libc::close(pipe[0]);
            let ok: u8 = if libc::unshare(libc::CLONE_NEWNET) == 0 {
                1
            } else {
                0
            };
            let _ = libc::write(pipe[1], (&raw const ok).cast::<libc::c_void>(), 1);
            // Stay alive until the parent has bind-mounted this namespace and kills us.
            loop {
                libc::pause();
            }
            #[allow(unreachable_code)]
            libc::_exit(0);
        }
    }
    unsafe { libc::close(pipe[1]) };
    let mut ok = 0u8;
    loop {
        let n = unsafe { libc::read(pipe[0], (&raw mut ok).cast::<libc::c_void>(), 1) };
        if n < 0 && last_err().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
    let result = if ok == 1 {
        let src = cstr(&format!("/proc/{pid}/ns/net"))?;
        let rc = unsafe {
            libc::mount(
                src.as_ptr(),
                cpath.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        if rc != 0 { Err(last_err()) } else { Ok(()) }
    } else {
        Err(io::Error::other("unshare(CLONE_NEWNET) failed in helper"))
    };
    unsafe {
        libc::close(pipe[0]);
        libc::kill(pid, libc::SIGKILL);
        let mut status = 0;
        while libc::waitpid(pid, &mut status, 0) < 0
            && last_err().kind() == io::ErrorKind::Interrupted
        {}
    }
    if result.is_err() {
        let _ = std::fs::remove_file(&path);
    }
    result
}

/// Removes a named network namespace, equivalent to `ip netns del <name>`.
/// Returns `Ok(false)` when it does not exist.
pub fn netns_del(name: &str) -> io::Result<bool> {
    let path = netns_path(name);
    if !path.exists() {
        return Ok(false);
    }
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))?;
    unsafe {
        libc::umount2(cpath.as_ptr(), libc::MNT_DETACH);
    }
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Opens a file descriptor for a named network namespace.
pub fn netns_open(name: &str) -> io::Result<OwnedFd> {
    let path = netns_path(name);
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))?;
    let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_err());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Runs `f` on a dedicated thread that has joined the named network namespace.
/// The calling thread's namespace is unchanged, which matters for async runtimes.
pub fn in_netns<T: Send>(
    name: &str,
    f: impl FnOnce(&mut Nl) -> io::Result<T> + Send,
) -> io::Result<T> {
    let ns = netns_open(name)?;
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                let rc = unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) };
                if rc != 0 {
                    return Err(last_err());
                }
                let mut nl = Nl::open()?;
                f(&mut nl)
            })
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("netns thread panicked")))
    })
}
