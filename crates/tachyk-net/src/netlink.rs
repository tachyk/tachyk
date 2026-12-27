//! Pure-Rust Linux netlink (`AF_NETLINK`) client for `NETLINK_ROUTE` (rtnetlink)
//! and `NETLINK_NETFILTER` (`nf_tables`).
//!
//! Replaces subprocess spawns of `ip`, `bridge`, and `iptables` with direct kernel
//! netlink sockets when available, while preserving command-based execution as a
//! probed fallback on non-Linux hosts or restricted namespaces.

use std::io;
use std::net::Ipv4Addr;

/// Network interface link metadata returned by an `RTM_GETLINK` netlink dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkLink {
    pub index: u32,
    pub name: String,
    pub mtu: u32,
    pub flags: u32,
    pub operstate: u8,
    pub mac: Option<[u8; 6]>,
}

impl NetlinkLink {
    /// Returns true if `IFF_UP` is set on this interface.
    #[inline]
    pub const fn is_up(&self) -> bool {
        (self.flags & 0x1) != 0
    }

    /// Returns true if `IFF_LOOPBACK` is set on this interface.
    #[inline]
    pub const fn is_loopback(&self) -> bool {
        (self.flags & 0x8) != 0
    }
}

/// IPv4 routing table entry returned by an `RTM_GETROUTE` netlink dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkRouteV4 {
    pub dst: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub oif_index: Option<u32>,
    pub table: u8,
    pub protocol: u8,
}

/// Aligns a netlink message or attribute length to the 4-byte netlink boundary.
#[inline]
pub const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Header size of `struct nlmsghdr` (16 bytes).
pub const NLMSG_HDRLEN: usize = 16;

/// Header size of `struct nfgenmsg` (4 bytes).
pub const NFGENMSG_LEN: usize = 4;

// Netlink message flags.
pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_MULTI: u16 = 0x0002;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_CREATE: u16 = 0x0400;

// Standard netlink control message types.
pub const NLMSG_NOOP: u16 = 0x01;
pub const NLMSG_ERROR: u16 = 0x02;
pub const NLMSG_DONE: u16 = 0x03;

// nfnetlink / nf_tables constants.
pub const NFNL_SUBSYS_NFTABLES: u16 = 10;
pub const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
pub const NFNL_MSG_BATCH_END: u16 = 0x11;
pub const NFT_MSG_NEWTABLE: u16 = 0;
pub const NFT_MSG_GETTABLE: u16 = 1;
pub const NFT_MSG_NEWCHAIN: u16 = 3;
pub const NFNETLINK_V0: u8 = 0;

/// Netfilter address families for `nf_tables`.
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_INET: u8 = 1;

// nf_tables table/chain attribute types.
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;

/// Pure-Rust `nf_tables` netlink batch wire encoder.
///
/// Builds atomic `NFNL_MSG_BATCH_BEGIN` .. `NFNL_MSG_BATCH_END` message sequences
/// that can be sent directly over a `NETLINK_NETFILTER` socket without invoking
/// `iptables` or `nft` binaries.
#[derive(Debug, Clone)]
pub struct NftBatchBuilder {
    buf: Vec<u8>,
    seq: u32,
}

impl NftBatchBuilder {
    /// Starts a new `nf_tables` atomic transaction batch.
    pub fn new(initial_seq: u32) -> Self {
        let mut this = Self {
            buf: Vec::with_capacity(512),
            seq: initial_seq,
        };
        this.push_batch_control(NFNL_MSG_BATCH_BEGIN);
        this
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn push_nlmsg(&mut self, msg_type: u16, flags: u16, family: u8, attrs: &[u8]) {
        let total_len = NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len();
        let aligned_len = nlmsg_align(total_len);
        let seq = self.next_seq();
        // struct nlmsghdr
        self.buf
            .extend_from_slice(&(total_len as u32).to_ne_bytes());
        self.buf.extend_from_slice(&msg_type.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes()); // pid = kernel
        // struct nfgenmsg { nfgen_family: u8, version: u8, res_id: __be16 }
        self.buf.push(family);
        self.buf.push(NFNETLINK_V0);
        self.buf
            .extend_from_slice(&NFNL_SUBSYS_NFTABLES.to_be_bytes());
        // attributes + padding
        self.buf.extend_from_slice(attrs);
        let pad = aligned_len - total_len;
        if pad > 0 {
            self.buf.resize(self.buf.len() + pad, 0);
        }
    }

    fn push_batch_control(&mut self, msg_type: u16) {
        self.push_nlmsg(msg_type, NLM_F_REQUEST, 0, &[]);
    }

    /// Appends an `NFT_MSG_NEWTABLE` command to create (or idempotently ensure) a table.
    pub fn add_table(&mut self, family: u8, table_name: &str) -> &mut Self {
        let mut attrs = Vec::with_capacity(table_name.len() + 8);
        push_nlattr_str(&mut attrs, NFTA_TABLE_NAME, table_name);
        let msg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE;
        self.push_nlmsg(
            msg_type,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            family,
            &attrs,
        );
        self
    }

    /// Appends an `NFT_MSG_NEWCHAIN` command to create a chain inside `table_name`.
    pub fn add_chain(&mut self, family: u8, table_name: &str, chain_name: &str) -> &mut Self {
        let mut attrs = Vec::with_capacity(table_name.len() + chain_name.len() + 16);
        push_nlattr_str(&mut attrs, NFTA_CHAIN_TABLE, table_name);
        push_nlattr_str(&mut attrs, NFTA_CHAIN_NAME, chain_name);
        let msg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN;
        self.push_nlmsg(
            msg_type,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            family,
            &attrs,
        );
        self
    }

    /// Finalizes the batch with `NFNL_MSG_BATCH_END` and returns the encoded wire buffer.
    pub fn finish(mut self) -> Vec<u8> {
        self.push_batch_control(NFNL_MSG_BATCH_END);
        self.buf
    }
}

fn push_nlattr_str(buf: &mut Vec<u8>, attr_type: u16, s: &str) {
    let payload_len = s.len() + 1; // NUL-terminated
    let nla_len = 4 + payload_len;
    let aligned = nlmsg_align(nla_len);
    buf.extend_from_slice(&(nla_len as u16).to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    let pad = aligned - nla_len;
    if pad > 0 {
        buf.resize(buf.len() + pad, 0);
    }
}

/// Probes whether the Linux `NETLINK_ROUTE` (rtnetlink) interface is usable without spawning `ip`.
pub fn probe_rtnetlink_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        RtNetlinkClient::open()
            .and_then(|mut c| c.list_links())
            .map(|links| !links.is_empty())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Probes whether the Linux `NETLINK_NETFILTER` (`nf_tables`) subsystem responds to
/// `NFT_MSG_GETTABLE` dump queries.
pub fn probe_nf_tables_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_impl::probe_nf_tables()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Pure-Rust `NETLINK_ROUTE` socket client for querying and mutating Linux links and routes.
pub struct RtNetlinkClient {
    #[cfg(target_os = "linux")]
    fd: std::os::fd::RawFd,
    #[cfg(target_os = "linux")]
    seq: u32,
}

impl RtNetlinkClient {
    /// Opens and binds a `NETLINK_ROUTE` socket with `SOCK_CLOEXEC`.
    pub fn open() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::open_rtnetlink()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Lists all network interfaces in the current network namespace via `RTM_GETLINK`.
    pub fn list_links(&mut self) -> io::Result<Vec<NetlinkLink>> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::list_links(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Lists all IPv4 routes in the current network namespace via `RTM_GETROUTE`.
    pub fn list_routes_v4(&mut self) -> io::Result<Vec<NetlinkRouteV4>> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::list_routes_v4(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Sets interface administrative state (`IFF_UP`) and optional MTU via `RTM_NEWLINK`.
    pub fn set_link_state(&mut self, ifindex: u32, up: bool, mtu: Option<u32>) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::set_link_state(self, ifindex, up, mtu)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, up, mtu);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for RtNetlinkClient {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is an owned netlink socket descriptor.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::mem;
    use std::os::fd::RawFd;

    const RTM_NEWLINK: u16 = 16;
    const RTM_GETLINK: u16 = 18;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_GETROUTE: u16 = 26;

    const IFLA_ADDRESS: u16 = 1;
    const IFLA_IFNAME: u16 = 3;
    const IFLA_MTU: u16 = 4;
    const IFLA_OPERSTATE: u16 = 16;

    const RTA_DST: u16 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_GATEWAY: u16 = 5;

    const IFINFOMSG_LEN: usize = 16;
    const RTMSG_LEN: usize = 12;

    fn open_netlink_socket(protocol: libc::c_int) -> io::Result<RawFd> {
        // SAFETY: Valid AF_NETLINK socket creation with SOCK_CLOEXEC.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0; // kernel assigns unique port id
        addr.nl_groups = 0;

        // SAFETY: `addr` is a valid sockaddr_nl for AF_NETLINK bind.
        let rc = unsafe {
            libc::bind(
                fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        // Prevent indefinite blocking if kernel ever drops a reply.
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast::<libc::c_void>(),
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        Ok(fd)
    }

    pub(super) fn open_rtnetlink() -> io::Result<RtNetlinkClient> {
        let fd = open_netlink_socket(libc::NETLINK_ROUTE)?;
        Ok(RtNetlinkClient { fd, seq: 1 })
    }

    fn send_to_kernel(fd: RawFd, payload: &[u8]) -> io::Result<()> {
        let mut dst: libc::sockaddr_nl = unsafe { mem::zeroed() };
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        dst.nl_pid = 0;
        dst.nl_groups = 0;

        // SAFETY: `fd` is an open netlink socket, `payload` and `dst` are valid.
        let sent = unsafe {
            libc::sendto(
                fd,
                payload.as_ptr().cast::<libc::c_void>(),
                payload.len(),
                0,
                (&raw const dst).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if (sent as usize) != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short netlink sendto",
            ));
        }
        Ok(())
    }

    fn recv_reply(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `fd` is an open netlink socket and `buf` is writable.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    fn read_u16_ne(b: &[u8]) -> u16 {
        u16::from_ne_bytes([b[0], b[1]])
    }

    fn read_u32_ne(b: &[u8]) -> u32 {
        u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
    }

    fn read_i32_ne(b: &[u8]) -> i32 {
        i32::from_ne_bytes([b[0], b[1], b[2], b[3]])
    }

    fn parse_attrs(mut slice: &[u8], mut f: impl FnMut(u16, &[u8])) {
        while slice.len() >= 4 {
            let nla_len = read_u16_ne(&slice[0..2]) as usize;
            let nla_type = read_u16_ne(&slice[2..4]) & 0x3fff;
            if nla_len < 4 || nla_len > slice.len() {
                break;
            }
            f(nla_type, &slice[4..nla_len]);
            let step = nlmsg_align(nla_len);
            if step == 0 || step > slice.len() {
                break;
            }
            slice = &slice[step..];
        }
    }

    pub(super) fn list_links(client: &mut RtNetlinkClient) -> io::Result<Vec<NetlinkLink>> {
        let seq = client.seq;
        client.seq = client.seq.wrapping_add(1);

        let mut req = [0u8; NLMSG_HDRLEN + IFINFOMSG_LEN];
        let total_len = req.len() as u32;
        req[0..4].copy_from_slice(&total_len.to_ne_bytes());
        req[4..6].copy_from_slice(&RTM_GETLINK.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req[8..12].copy_from_slice(&seq.to_ne_bytes());
        req[12..16].copy_from_slice(&0u32.to_ne_bytes());
        // ifinfomsg.ifi_family = AF_UNSPEC (0)
        send_to_kernel(client.fd, &req)?;

        let mut links = Vec::new();
        let mut buf = vec![0u8; 32 * 1024];

        loop {
            let n = recv_reply(client.fd, &mut buf)?;
            let mut offset = 0usize;
            let mut done = false;

            while offset + NLMSG_HDRLEN <= n {
                let hdr = &buf[offset..offset + NLMSG_HDRLEN];
                let nlmsg_len = read_u32_ne(&hdr[0..4]) as usize;
                let nlmsg_type = read_u16_ne(&hdr[4..6]);
                if nlmsg_len < NLMSG_HDRLEN || offset + nlmsg_len > n {
                    break;
                }
                let payload = &buf[offset + NLMSG_HDRLEN..offset + nlmsg_len];
                match nlmsg_type {
                    NLMSG_DONE => {
                        done = true;
                        break;
                    }
                    NLMSG_ERROR => {
                        if payload.len() >= 4 {
                            let errno = -read_i32_ne(&payload[0..4]);
                            if errno != 0 {
                                return Err(io::Error::from_raw_os_error(errno));
                            }
                        }
                        done = true;
                        break;
                    }
                    RTM_NEWLINK if payload.len() >= IFINFOMSG_LEN => {
                        let index = read_i32_ne(&payload[4..8]).max(0) as u32;
                        let flags = read_u32_ne(&payload[8..12]);
                        let mut name = String::new();
                        let mut mtu = 0u32;
                        let mut operstate = 0u8;
                        let mut mac = None;
                        parse_attrs(&payload[IFINFOMSG_LEN..], |ty, data| match ty {
                            IFLA_IFNAME => {
                                let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                                name = String::from_utf8_lossy(&data[..end]).into_owned();
                            }
                            IFLA_MTU if data.len() >= 4 => {
                                mtu = read_u32_ne(&data[0..4]);
                            }
                            IFLA_OPERSTATE if !data.is_empty() => {
                                operstate = data[0];
                            }
                            IFLA_ADDRESS if data.len() == 6 => {
                                mac = Some([data[0], data[1], data[2], data[3], data[4], data[5]]);
                            }
                            _ => {}
                        });
                        links.push(NetlinkLink {
                            index,
                            name,
                            mtu,
                            flags,
                            operstate,
                            mac,
                        });
                    }
                    _ => {}
                }
                offset += nlmsg_align(nlmsg_len);
            }

            if done {
                break;
            }
        }

        Ok(links)
    }

    pub(super) fn list_routes_v4(client: &mut RtNetlinkClient) -> io::Result<Vec<NetlinkRouteV4>> {
        let seq = client.seq;
        client.seq = client.seq.wrapping_add(1);

        let mut req = [0u8; NLMSG_HDRLEN + RTMSG_LEN];
        let total_len = req.len() as u32;
        req[0..4].copy_from_slice(&total_len.to_ne_bytes());
        req[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req[8..12].copy_from_slice(&seq.to_ne_bytes());
        req[12..16].copy_from_slice(&0u32.to_ne_bytes());
        // rtmsg.rtm_family = AF_INET
        req[NLMSG_HDRLEN] = libc::AF_INET as u8;
        send_to_kernel(client.fd, &req)?;

        let mut routes = Vec::new();
        let mut buf = vec![0u8; 32 * 1024];

        loop {
            let n = recv_reply(client.fd, &mut buf)?;
            let mut offset = 0usize;
            let mut done = false;

            while offset + NLMSG_HDRLEN <= n {
                let hdr = &buf[offset..offset + NLMSG_HDRLEN];
                let nlmsg_len = read_u32_ne(&hdr[0..4]) as usize;
                let nlmsg_type = read_u16_ne(&hdr[4..6]);
                if nlmsg_len < NLMSG_HDRLEN || offset + nlmsg_len > n {
                    break;
                }
                let payload = &buf[offset + NLMSG_HDRLEN..offset + nlmsg_len];
                match nlmsg_type {
                    NLMSG_DONE => {
                        done = true;
                        break;
                    }
                    NLMSG_ERROR => {
                        if payload.len() >= 4 {
                            let errno = -read_i32_ne(&payload[0..4]);
                            if errno != 0 {
                                return Err(io::Error::from_raw_os_error(errno));
                            }
                        }
                        done = true;
                        break;
                    }
                    RTM_NEWROUTE if payload.len() >= RTMSG_LEN => {
                        let family = payload[0];
                        if family == libc::AF_INET as u8 {
                            let prefix_len = payload[1];
                            let table = payload[4];
                            let protocol = payload[5];
                            let mut dst = Ipv4Addr::UNSPECIFIED;
                            let mut gateway = None;
                            let mut oif_index = None;
                            parse_attrs(&payload[RTMSG_LEN..], |ty, data| match ty {
                                RTA_DST if data.len() >= 4 => {
                                    dst = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
                                }
                                RTA_GATEWAY if data.len() >= 4 => {
                                    gateway =
                                        Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
                                }
                                RTA_OIF if data.len() >= 4 => {
                                    oif_index = Some(read_u32_ne(&data[0..4]));
                                }
                                _ => {}
                            });
                            routes.push(NetlinkRouteV4 {
                                dst,
                                prefix_len,
                                gateway,
                                oif_index,
                                table,
                                protocol,
                            });
                        }
                    }
                    _ => {}
                }
                offset += nlmsg_align(nlmsg_len);
            }

            if done {
                break;
            }
        }

        Ok(routes)
    }

    pub(super) fn set_link_state(
        client: &mut RtNetlinkClient,
        ifindex: u32,
        up: bool,
        mtu: Option<u32>,
    ) -> io::Result<()> {
        let seq = client.seq;
        client.seq = client.seq.wrapping_add(1);

        let mut msg = Vec::with_capacity(NLMSG_HDRLEN + IFINFOMSG_LEN + 16);
        msg.resize(NLMSG_HDRLEN + IFINFOMSG_LEN, 0);
        // ifinfomsg: ifi_index at offset 4, ifi_flags at 8, ifi_change at 12
        msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&(ifindex as i32).to_ne_bytes());
        let iff_up: u32 = 0x1;
        let flags = if up { iff_up } else { 0 };
        msg[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12].copy_from_slice(&flags.to_ne_bytes());
        msg[NLMSG_HDRLEN + 12..NLMSG_HDRLEN + 16].copy_from_slice(&iff_up.to_ne_bytes());

        if let Some(m) = mtu {
            msg.extend_from_slice(&8u16.to_ne_bytes());
            msg.extend_from_slice(&IFLA_MTU.to_ne_bytes());
            msg.extend_from_slice(&m.to_ne_bytes());
        }

        let total_len = msg.len() as u32;
        msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
        msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
        msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        msg[8..12].copy_from_slice(&seq.to_ne_bytes());
        msg[12..16].copy_from_slice(&0u32.to_ne_bytes());

        send_to_kernel(client.fd, &msg)?;

        let mut buf = [0u8; 4096];
        let n = recv_reply(client.fd, &mut buf)?;
        if n >= NLMSG_HDRLEN + 4 && read_u16_ne(&buf[4..6]) == NLMSG_ERROR {
            let errno = -read_i32_ne(&buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 4]);
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(errno));
            }
            return Ok(());
        }
        Err(io::Error::other("unexpected netlink reply to RTM_NEWLINK"))
    }

    pub(super) fn probe_nf_tables() -> bool {
        let Ok(fd) = open_netlink_socket(libc::NETLINK_NETFILTER) else {
            return false;
        };
        let mut req = [0u8; NLMSG_HDRLEN + NFGENMSG_LEN];
        let total_len = req.len() as u32;
        let msg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETTABLE;
        req[0..4].copy_from_slice(&total_len.to_ne_bytes());
        req[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes());
        req[12..16].copy_from_slice(&0u32.to_ne_bytes());
        // nfgenmsg { nfgen_family = AF_UNSPEC, version = NFNETLINK_V0, res_id = 0 }
        req[NLMSG_HDRLEN] = 0;
        req[NLMSG_HDRLEN + 1] = NFNETLINK_V0;

        let ok = if send_to_kernel(fd, &req).is_ok() {
            let mut buf = [0u8; 4096];
            match recv_reply(fd, &mut buf) {
                Ok(n) if n >= NLMSG_HDRLEN => {
                    let reply_type = read_u16_ne(&buf[4..6]);
                    if reply_type == NLMSG_ERROR && n >= NLMSG_HDRLEN + 4 {
                        let errno = -read_i32_ne(&buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 4]);
                        // EPERM means nf_tables IS present in the kernel (just needs CAP_NET_ADMIN);
                        // ENOENT / EOPNOTSUPP / EPROTONOSUPPORT means subsystem unavailable.
                        errno == 0 || errno == libc::EPERM
                    } else {
                        true
                    }
                }
                _ => false,
            }
        } else {
            false
        };

        // SAFETY: `fd` was opened above and is owned by this function.
        unsafe {
            libc::close(fd);
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nft_batch_builder_encodes_aligned_transaction() {
        let mut builder = NftBatchBuilder::new(10);
        builder.add_table(NFPROTO_INET, "tachyk_nat").add_chain(
            NFPROTO_INET,
            "tachyk_nat",
            "prerouting",
        );
        let buf = builder.finish();

        // Must be 4-byte aligned and contain 4 netlink messages:
        // BATCH_BEGIN + NEWTABLE + NEWCHAIN + BATCH_END.
        assert_eq!(buf.len() % 4, 0);
        let mut offset = 0usize;
        let mut types = Vec::new();
        while offset + NLMSG_HDRLEN <= buf.len() {
            let len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
            let ty = u16::from_ne_bytes(buf[offset + 4..offset + 6].try_into().unwrap());
            assert!(len >= NLMSG_HDRLEN + NFGENMSG_LEN);
            types.push(ty);
            offset += nlmsg_align(len);
        }
        assert_eq!(offset, buf.len());
        assert_eq!(
            types,
            vec![
                NFNL_MSG_BATCH_BEGIN,
                (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE,
                (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN,
                NFNL_MSG_BATCH_END,
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rtnetlink_lists_loopback_and_routes_on_linux() {
        assert!(probe_rtnetlink_available(), "rtnetlink must work on Linux");
        let mut client = RtNetlinkClient::open().expect("open rtnetlink");
        let links = client.list_links().expect("list_links");
        assert!(
            links.iter().any(|l| l.name == "lo" && l.is_loopback()),
            "expected loopback interface 'lo' in {links:?}"
        );
        let routes = client.list_routes_v4().expect("list_routes_v4");
        assert!(
            !routes.is_empty(),
            "expected at least one IPv4 route via RTM_GETROUTE"
        );
        // Also ensure nf_tables probe is non-fatal on Linux.
        let _ = probe_nf_tables_available();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run explicitly with --release -- --ignored --nocapture for A/B latency measurement"]
    fn rtnetlink_vs_ip_subprocess_ab_benchmark() {
        use std::process::Command;
        use std::time::Instant;

        const ITERS: usize = 200;

        // Warmup
        let mut client = RtNetlinkClient::open().expect("open rtnetlink");
        let _ = client.list_links().expect("warmup links");
        let _ = client.list_routes_v4().expect("warmup routes");

        let t0 = Instant::now();
        let mut nl_links_total = 0usize;
        let mut nl_routes_total = 0usize;
        for _ in 0..ITERS {
            nl_links_total += client.list_links().expect("list_links").len();
            nl_routes_total += client.list_routes_v4().expect("list_routes_v4").len();
        }
        let nl_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let mut ip_ok = 0usize;
        for _ in 0..ITERS {
            let o1 = Command::new("ip")
                .args(["-o", "link", "show"])
                .output()
                .expect("ip link");
            let o2 = Command::new("ip")
                .args(["-o", "route", "show"])
                .output()
                .expect("ip route");
            if o1.status.success() && o2.status.success() {
                ip_ok += 1;
            }
        }
        let ip_elapsed = t1.elapsed();

        let nl_us = nl_elapsed.as_secs_f64() * 1e6 / (ITERS as f64);
        let ip_us = ip_elapsed.as_secs_f64() * 1e6 / (ITERS as f64);
        let speedup = ip_us / nl_us.max(0.001);
        println!(
            "BENCH_RTNETLINK_VS_IP iters={ITERS} nl_links_total={nl_links_total} nl_routes_total={nl_routes_total} ip_ok={ip_ok} rtnetlink_us_per_iter={nl_us:.2} ip_subprocess_us_per_iter={ip_us:.2} speedup={speedup:.2}x"
        );
        assert_eq!(ip_ok, ITERS);
        assert!(nl_links_total >= ITERS);
    }
}
