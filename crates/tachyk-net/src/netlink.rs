//! Pure-Rust Linux netlink (`AF_NETLINK`) client for `NETLINK_ROUTE` (rtnetlink)
//! and `NETLINK_NETFILTER` (`nf_tables`).
//!
//! Replaces subprocess spawns of `ip`, `bridge`, and `iptables` with direct kernel
//! netlink sockets when available, while preserving command-based execution as a
//! probed fallback on non-Linux hosts or restricted namespaces.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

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
pub const NLM_F_REPLACE: u16 = 0x0100;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_APPEND: u16 = 0x0800;
pub const NLA_F_NESTED: u16 = 0x8000;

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
pub const NFT_MSG_DELTABLE: u16 = 2;
pub const NFT_MSG_NEWCHAIN: u16 = 3;
pub const NFT_MSG_NEWRULE: u16 = 6;
pub const NFT_MSG_DELRULE: u16 = 8;
pub const NFNETLINK_V0: u8 = 0;

/// Netfilter address families for `nf_tables`.
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_INET: u8 = 1;

// nf_tables table/chain attribute types.
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;
const NFTA_NAT_TYPE: u16 = 1;
const NFTA_NAT_FAMILY: u16 = 2;
const NFTA_NAT_REG_ADDR_MIN: u16 = 3;
const NFTA_NAT_REG_PROTO_MIN: u16 = 5;
const NFT_REG_1: u32 = 1;
const NFT_REG_2: u32 = 2;
const NFT_CMP_EQ: u32 = 0;
const NFT_META_L4PROTO: u32 = 16;
const NFT_META_MARK: u32 = 3;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
const NFT_NAT_DNAT: u32 = 1;
/// Netfilter IPv4/inet hook numbers.
pub const NF_INET_PRE_ROUTING: u32 = 0;
pub const NF_INET_LOCAL_OUT: u32 = 3;
pub const NF_INET_POST_ROUTING: u32 = 4;
/// Standard netfilter NAT priorities.
pub const NF_IP_PRI_NAT_DST: i32 = -100;
pub const NF_IP_PRI_NAT_SRC: i32 = 100;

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

    /// Appends an `NFT_MSG_DELTABLE` command to cleanly replace an existing table.
    pub fn delete_table(&mut self, family: u8, table_name: &str) -> &mut Self {
        let mut attrs = Vec::with_capacity(table_name.len() + 8);
        push_nlattr_str(&mut attrs, NFTA_TABLE_NAME, table_name);
        let msg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELTABLE;
        self.push_nlmsg(msg_type, NLM_F_REQUEST | NLM_F_ACK, family, &attrs);
        self
    }

    /// Appends an `NFT_MSG_NEWCHAIN` command registering a netfilter base chain
    /// (for example `type nat hook prerouting priority -100`).
    pub fn add_base_chain(
        &mut self,
        family: u8,
        table_name: &str,
        chain_name: &str,
        chain_type: &str,
        hooknum: u32,
        priority: i32,
    ) -> &mut Self {
        let mut attrs = Vec::with_capacity(table_name.len() + chain_name.len() + 48);
        push_nlattr_str(&mut attrs, NFTA_CHAIN_TABLE, table_name);
        push_nlattr_str(&mut attrs, NFTA_CHAIN_NAME, chain_name);
        push_nlattr_str(&mut attrs, NFTA_CHAIN_TYPE, chain_type);
        let mut hook = Vec::with_capacity(16);
        push_nlattr_u32_be(&mut hook, NFTA_HOOK_HOOKNUM, hooknum);
        push_nlattr_u32_be(&mut hook, NFTA_HOOK_PRIORITY, priority as u32);
        push_nlattr_nested(&mut attrs, NFTA_CHAIN_HOOK, &hook);
        let msg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN;
        self.push_nlmsg(
            msg_type,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            family,
            &attrs,
        );
        self
    }

    /// Appends an `NFT_MSG_NEWRULE` DNAT rule matching optional destination IPv4,
    /// L4 protocol (`6`=TCP, `17`=UDP), and destination port, translating to `target_ip:target_port`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_dnat_rule_v4(
        &mut self,
        family: u8,
        table_name: &str,
        chain_name: &str,
        dst_ip: Option<Ipv4Addr>,
        proto: u8,
        dst_port: u16,
        target_ip: Ipv4Addr,
        target_port: u16,
    ) -> &mut Self {
        let mut exprs = Vec::with_capacity(256);

        // 1. Optional destination IPv4 match: payload(network, offset=16, len=4) == dst_ip
        if let Some(ip) = dst_ip {
            let mut pl = Vec::with_capacity(32);
            push_nlattr_u32_be(&mut pl, NFTA_PAYLOAD_DREG, NFT_REG_1);
            push_nlattr_u32_be(&mut pl, NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER);
            push_nlattr_u32_be(&mut pl, NFTA_PAYLOAD_OFFSET, 16);
            push_nlattr_u32_be(&mut pl, NFTA_PAYLOAD_LEN, 4);
            push_nft_expr(&mut exprs, "payload", &pl);

            push_nft_cmp_eq(&mut exprs, NFT_REG_1, &ip.octets());
        }

        // 2. Match L4 protocol via meta l4proto == proto
        {
            let mut meta = Vec::with_capacity(16);
            push_nlattr_u32_be(&mut meta, NFTA_META_KEY, NFT_META_L4PROTO);
            push_nlattr_u32_be(&mut meta, NFTA_META_DREG, NFT_REG_1);
            push_nft_expr(&mut exprs, "meta", &meta);
            push_nft_cmp_eq(&mut exprs, NFT_REG_1, &[proto]);
        }

        // 3. Match destination port: payload(transport, offset=2, len=2) == dst_port (big-endian)
        {
            let mut pl = Vec::with_capacity(32);
            push_nlattr_u32_be(&mut pl, NFTA_PAYLOAD_DREG, NFT_REG_1);
            push_nlattr_u32_be(&mut pl, NFTA_PAYLOAD_BASE, NFT_PAYLOAD_TRANSPORT_HEADER);
            push_nlattr_u32_be(&mut pl, NFTA_PAYLOAD_OFFSET, 2);
            push_nlattr_u32_be(&mut pl, NFTA_PAYLOAD_LEN, 2);
            push_nft_expr(&mut exprs, "payload", &pl);
            push_nft_cmp_eq(&mut exprs, NFT_REG_1, &dst_port.to_be_bytes());
        }

        // 4. Load target IPv4 into REG_1 and target port into REG_2, then invoke nat(DNAT)
        push_nft_immediate(&mut exprs, NFT_REG_1, &target_ip.octets());
        push_nft_immediate(&mut exprs, NFT_REG_2, &target_port.to_be_bytes());
        {
            let mut nat = Vec::with_capacity(32);
            push_nlattr_u32_be(&mut nat, NFTA_NAT_TYPE, NFT_NAT_DNAT);
            push_nlattr_u32_be(&mut nat, NFTA_NAT_FAMILY, u32::from(NFPROTO_IPV4));
            push_nlattr_u32_be(&mut nat, NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
            push_nlattr_u32_be(&mut nat, NFTA_NAT_REG_PROTO_MIN, NFT_REG_2);
            push_nft_expr(&mut exprs, "nat", &nat);
        }

        let mut attrs = Vec::with_capacity(table_name.len() + chain_name.len() + exprs.len() + 24);
        push_nlattr_str(&mut attrs, NFTA_RULE_TABLE, table_name);
        push_nlattr_str(&mut attrs, NFTA_RULE_CHAIN, chain_name);
        push_nlattr_nested(&mut attrs, NFTA_RULE_EXPRESSIONS, &exprs);

        let msg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
        self.push_nlmsg(
            msg_type,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK,
            family,
            &attrs,
        );
        self
    }

    /// Appends an `NFT_MSG_NEWRULE` postrouting masquerade rule matching `meta mark == mark`.
    pub fn add_masquerade_rule(
        &mut self,
        family: u8,
        table_name: &str,
        chain_name: &str,
        mark: u32,
    ) -> &mut Self {
        let mut exprs = Vec::with_capacity(96);
        let mut meta = Vec::with_capacity(16);
        push_nlattr_u32_be(&mut meta, NFTA_META_KEY, NFT_META_MARK);
        push_nlattr_u32_be(&mut meta, NFTA_META_DREG, NFT_REG_1);
        push_nft_expr(&mut exprs, "meta", &meta);
        push_nft_cmp_eq(&mut exprs, NFT_REG_1, &mark.to_ne_bytes());
        push_nft_expr(&mut exprs, "masq", &[]);

        let mut attrs = Vec::with_capacity(table_name.len() + chain_name.len() + exprs.len() + 24);
        push_nlattr_str(&mut attrs, NFTA_RULE_TABLE, table_name);
        push_nlattr_str(&mut attrs, NFTA_RULE_CHAIN, chain_name);
        push_nlattr_nested(&mut attrs, NFTA_RULE_EXPRESSIONS, &exprs);

        let msg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
        self.push_nlmsg(
            msg_type,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK,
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

fn push_nlattr_bytes(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let nla_len = 4 + payload.len();
    let aligned = nlmsg_align(nla_len);
    buf.extend_from_slice(&(nla_len as u16).to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = aligned - nla_len;
    if pad > 0 {
        buf.resize(buf.len() + pad, 0);
    }
}

fn push_nlattr_u8(buf: &mut Vec<u8>, attr_type: u16, val: u8) {
    push_nlattr_bytes(buf, attr_type, &[val]);
}

fn push_nlattr_u16(buf: &mut Vec<u8>, attr_type: u16, val: u16) {
    push_nlattr_bytes(buf, attr_type, &val.to_ne_bytes());
}

fn push_nlattr_u16_be(buf: &mut Vec<u8>, attr_type: u16, val: u16) {
    push_nlattr_bytes(buf, attr_type, &val.to_be_bytes());
}

fn push_nlattr_u32(buf: &mut Vec<u8>, attr_type: u16, val: u32) {
    push_nlattr_bytes(buf, attr_type, &val.to_ne_bytes());
}

fn push_nlattr_u32_be(buf: &mut Vec<u8>, attr_type: u16, val: u32) {
    push_nlattr_bytes(buf, attr_type, &val.to_be_bytes());
}

fn push_nlattr_nested(buf: &mut Vec<u8>, attr_type: u16, nested_payload: &[u8]) {
    push_nlattr_bytes(buf, attr_type | NLA_F_NESTED, nested_payload);
}

fn push_nft_expr(list: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut elem = Vec::with_capacity(name.len() + data.len() + 16);
    push_nlattr_str(&mut elem, NFTA_EXPR_NAME, name);
    if !data.is_empty() {
        push_nlattr_nested(&mut elem, NFTA_EXPR_DATA, data);
    }
    push_nlattr_nested(list, NFTA_LIST_ELEM, &elem);
}

fn push_nft_cmp_eq(list: &mut Vec<u8>, sreg: u32, value: &[u8]) {
    let mut data_attr = Vec::with_capacity(value.len() + 8);
    push_nlattr_bytes(&mut data_attr, NFTA_DATA_VALUE, value);
    let mut cmp = Vec::with_capacity(data_attr.len() + 24);
    push_nlattr_u32_be(&mut cmp, NFTA_CMP_SREG, sreg);
    push_nlattr_u32_be(&mut cmp, NFTA_CMP_OP, NFT_CMP_EQ);
    push_nlattr_nested(&mut cmp, NFTA_CMP_DATA, &data_attr);
    push_nft_expr(list, "cmp", &cmp);
}

fn push_nft_immediate(list: &mut Vec<u8>, dreg: u32, value: &[u8]) {
    let mut data_attr = Vec::with_capacity(value.len() + 8);
    push_nlattr_bytes(&mut data_attr, NFTA_DATA_VALUE, value);
    let mut imm = Vec::with_capacity(data_attr.len() + 16);
    push_nlattr_u32_be(&mut imm, NFTA_IMMEDIATE_DREG, dreg);
    push_nlattr_nested(&mut imm, NFTA_IMMEDIATE_DATA, &data_attr);
    push_nft_expr(list, "immediate", &imm);
}

// rtnetlink & WireGuard genetlink wire constants shared across platform-independent encoders.
const WIRE_RTM_NEWLINK: u16 = 16;
const WIRE_RTM_NEWROUTE: u16 = 24;
const WIRE_RTM_DELROUTE: u16 = 25;
const WIRE_RTM_NEWNEIGH: u16 = 28;
const WIRE_RTM_DELNEIGH: u16 = 29;
const WIRE_IFINFOMSG_LEN: usize = 16;
const WIRE_RTMSG_LEN: usize = 12;
const WIRE_NDMSG_LEN: usize = 12;

const WIRE_IFLA_IFNAME: u16 = 3;
const WIRE_IFLA_LINKINFO: u16 = 18;
const WIRE_IFLA_INFO_KIND: u16 = 1;
const WIRE_IFLA_INFO_DATA: u16 = 2;

const IFLA_VXLAN_ID: u16 = 1;
const IFLA_VXLAN_LINK: u16 = 3;
const IFLA_VXLAN_LOCAL: u16 = 4;
const IFLA_VXLAN_LEARNING: u16 = 7;
const IFLA_VXLAN_PORT: u16 = 15;

const WIRE_RTA_DST: u16 = 1;
const WIRE_RTA_OIF: u16 = 4;
const WIRE_RTA_GATEWAY: u16 = 5;
const WIRE_RT_TABLE_MAIN: u8 = 254;
const WIRE_RTPROT_BOOT: u8 = 3;
const WIRE_RT_SCOPE_UNIVERSE: u8 = 0;
const WIRE_RT_SCOPE_LINK: u8 = 253;
const WIRE_RT_SCOPE_NOWHERE: u8 = 255;
const WIRE_RTN_UNICAST: u8 = 1;
const WIRE_RTNH_F_ONLINK: u32 = 4;

const WIRE_AF_INET: u8 = 2;
const WIRE_AF_BRIDGE: u8 = 7;
const WIRE_NDA_DST: u16 = 1;
const WIRE_NDA_LLADDR: u16 = 2;
const WIRE_NUD_NOARP: u16 = 0x40;
const WIRE_NUD_PERMANENT: u16 = 0x80;
const WIRE_NTF_SELF: u8 = 0x02;

// WireGuard Generic Netlink UAPI attributes.
const WG_CMD_SET_DEVICE: u8 = 1;
const WG_GENL_VERSION: u8 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REMOVE_ME: u32 = 1 << 0;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 1 << 1;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

/// WireGuard peer mutation descriptor for `WireGuardNetlinkClient::set_device`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeerConfig {
    pub public_key: [u8; 32],
    pub endpoint: Option<SocketAddrV4>,
    pub allowed_ips: Vec<(Ipv4Addr, u8)>,
    pub persistent_keepalive: Option<u16>,
    pub remove: bool,
}

/// Decodes a standard 44-character base64 WireGuard key into its 32-byte raw form.
pub fn decode_base64_32(input: &str) -> Option<[u8; 32]> {
    let s = input.trim().as_bytes();
    if s.len() != 44 || s[43] != b'=' {
        return None;
    }
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = [0u8; 32];
    let mut oi = 0usize;
    for chunk in s.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = val(chunk[2])?;
        out[oi] = (a << 2) | (b >> 4);
        oi += 1;
        out[oi] = (b << 4) | (c >> 2);
        oi += 1;
        if chunk[3] != b'=' {
            let d = val(chunk[3])?;
            out[oi] = (c << 6) | d;
            oi += 1;
        }
    }
    if oi == 32 { Some(out) } else { None }
}

/// Encodes an `RTM_NEWLINK` netlink message creating a VXLAN interface (`nolearning`).
pub fn encode_vxlan_newlink(
    seq: u32,
    name: &str,
    vni: u32,
    local: Ipv4Addr,
    dst_port: u16,
    parent_ifindex: Option<u32>,
) -> Vec<u8> {
    let mut vxlan_data = Vec::with_capacity(48);
    push_nlattr_u32(&mut vxlan_data, IFLA_VXLAN_ID, vni);
    if let Some(parent) = parent_ifindex {
        push_nlattr_u32(&mut vxlan_data, IFLA_VXLAN_LINK, parent);
    }
    push_nlattr_bytes(&mut vxlan_data, IFLA_VXLAN_LOCAL, &local.octets());
    push_nlattr_u8(&mut vxlan_data, IFLA_VXLAN_LEARNING, 0);
    push_nlattr_u16_be(&mut vxlan_data, IFLA_VXLAN_PORT, dst_port);

    let mut linkinfo = Vec::with_capacity(vxlan_data.len() + 24);
    push_nlattr_str(&mut linkinfo, WIRE_IFLA_INFO_KIND, "vxlan");
    push_nlattr_nested(&mut linkinfo, WIRE_IFLA_INFO_DATA, &vxlan_data);

    let mut msg = Vec::with_capacity(NLMSG_HDRLEN + WIRE_IFINFOMSG_LEN + linkinfo.len() + 32);
    msg.resize(NLMSG_HDRLEN + WIRE_IFINFOMSG_LEN, 0);
    push_nlattr_str(&mut msg, WIRE_IFLA_IFNAME, name);
    push_nlattr_nested(&mut msg, WIRE_IFLA_LINKINFO, &linkinfo);

    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg[4..6].copy_from_slice(&WIRE_RTM_NEWLINK.to_ne_bytes());
    msg[6..8]
        .copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL).to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&0u32.to_ne_bytes());
    msg
}

/// Encodes an `RTM_NEWLINK` netlink message creating a WireGuard interface.
pub fn encode_wireguard_newlink(seq: u32, name: &str) -> Vec<u8> {
    let mut linkinfo = Vec::with_capacity(24);
    push_nlattr_str(&mut linkinfo, WIRE_IFLA_INFO_KIND, "wireguard");

    let mut msg = Vec::with_capacity(NLMSG_HDRLEN + WIRE_IFINFOMSG_LEN + linkinfo.len() + 32);
    msg.resize(NLMSG_HDRLEN + WIRE_IFINFOMSG_LEN, 0);
    push_nlattr_str(&mut msg, WIRE_IFLA_IFNAME, name);
    push_nlattr_nested(&mut msg, WIRE_IFLA_LINKINFO, &linkinfo);

    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg[4..6].copy_from_slice(&WIRE_RTM_NEWLINK.to_ne_bytes());
    msg[6..8]
        .copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL).to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&0u32.to_ne_bytes());
    msg
}

/// Encodes an `RTM_NEWROUTE` or `RTM_DELROUTE` IPv4 route mutation message.
pub fn encode_route_v4(
    seq: u32,
    delete: bool,
    dst: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
    oif_index: u32,
    onlink: bool,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(NLMSG_HDRLEN + WIRE_RTMSG_LEN + 32);
    msg.resize(NLMSG_HDRLEN + WIRE_RTMSG_LEN, 0);
    // struct rtmsg
    msg[NLMSG_HDRLEN] = WIRE_AF_INET;
    msg[NLMSG_HDRLEN + 1] = prefix_len;
    msg[NLMSG_HDRLEN + 4] = WIRE_RT_TABLE_MAIN;
    msg[NLMSG_HDRLEN + 5] = if delete { 0 } else { WIRE_RTPROT_BOOT };
    // A delete must match the route regardless of its scope. Routes installed
    // with a gateway (`via <gw> onlink`) have scope universe, so a delete that
    // asks for scope link silently fails with ESRCH and leaves the route in
    // place. RT_SCOPE_NOWHERE is the kernel wildcard for "any scope".
    msg[NLMSG_HDRLEN + 6] = if delete {
        WIRE_RT_SCOPE_NOWHERE
    } else if gateway.is_some() {
        WIRE_RT_SCOPE_UNIVERSE
    } else {
        WIRE_RT_SCOPE_LINK
    };
    msg[NLMSG_HDRLEN + 7] = WIRE_RTN_UNICAST;
    if onlink && !delete {
        msg[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12].copy_from_slice(&WIRE_RTNH_F_ONLINK.to_ne_bytes());
    }

    push_nlattr_bytes(&mut msg, WIRE_RTA_DST, &dst.octets());
    if let Some(gw) = gateway {
        push_nlattr_bytes(&mut msg, WIRE_RTA_GATEWAY, &gw.octets());
    }
    push_nlattr_u32(&mut msg, WIRE_RTA_OIF, oif_index);

    let msg_type = if delete {
        WIRE_RTM_DELROUTE
    } else {
        WIRE_RTM_NEWROUTE
    };
    let flags = if delete {
        NLM_F_REQUEST | NLM_F_ACK
    } else {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    };
    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    msg[6..8].copy_from_slice(&flags.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&0u32.to_ne_bytes());
    msg
}

/// Encodes an `RTM_NEWNEIGH` or `RTM_DELNEIGH` permanent IPv4 ARP neighbor entry.
pub fn encode_neigh_v4(
    seq: u32,
    delete: bool,
    ifindex: u32,
    ip: Ipv4Addr,
    mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(NLMSG_HDRLEN + WIRE_NDMSG_LEN + 28);
    msg.resize(NLMSG_HDRLEN + WIRE_NDMSG_LEN, 0);
    // struct ndmsg { ndm_family(0), pad(1..4), ndm_ifindex(4..8), ndm_state(8..10), ndm_flags(10), ndm_type(11) }
    msg[NLMSG_HDRLEN] = WIRE_AF_INET;
    msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&(ifindex as i32).to_ne_bytes());
    msg[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 10].copy_from_slice(&WIRE_NUD_PERMANENT.to_ne_bytes());

    push_nlattr_bytes(&mut msg, WIRE_NDA_DST, &ip.octets());
    if let Some(m) = mac {
        push_nlattr_bytes(&mut msg, WIRE_NDA_LLADDR, &m);
    }

    let msg_type = if delete {
        WIRE_RTM_DELNEIGH
    } else {
        WIRE_RTM_NEWNEIGH
    };
    let flags = if delete {
        NLM_F_REQUEST | NLM_F_ACK
    } else {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    };
    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    msg[6..8].copy_from_slice(&flags.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&0u32.to_ne_bytes());
    msg
}

/// Encodes an `AF_BRIDGE` `RTM_NEWNEIGH` / `RTM_DELNEIGH` VXLAN FDB entry (`self`).
pub fn encode_fdb_v4(
    seq: u32,
    delete: bool,
    append: bool,
    ifindex: u32,
    mac: [u8; 6],
    dst_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(NLMSG_HDRLEN + WIRE_NDMSG_LEN + 28);
    msg.resize(NLMSG_HDRLEN + WIRE_NDMSG_LEN, 0);
    msg[NLMSG_HDRLEN] = WIRE_AF_BRIDGE;
    msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&(ifindex as i32).to_ne_bytes());
    let state = WIRE_NUD_NOARP | WIRE_NUD_PERMANENT;
    msg[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 10].copy_from_slice(&state.to_ne_bytes());
    msg[NLMSG_HDRLEN + 10] = WIRE_NTF_SELF;

    push_nlattr_bytes(&mut msg, WIRE_NDA_LLADDR, &mac);
    push_nlattr_bytes(&mut msg, WIRE_NDA_DST, &dst_ip.octets());

    let msg_type = if delete {
        WIRE_RTM_DELNEIGH
    } else {
        WIRE_RTM_NEWNEIGH
    };
    let flags = if delete {
        NLM_F_REQUEST | NLM_F_ACK
    } else if append {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND
    } else {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    };
    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    msg[6..8].copy_from_slice(&flags.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&0u32.to_ne_bytes());
    msg
}

/// Encodes a WireGuard `WG_CMD_SET_DEVICE` Generic Netlink message.
pub fn encode_wg_set_device(
    seq: u32,
    family_id: u16,
    ifname: &str,
    listen_port: Option<u16>,
    private_key: Option<[u8; 32]>,
    peers: &[WgPeerConfig],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(NLMSG_HDRLEN + 4 + 128 + peers.len() * 128);
    msg.resize(NLMSG_HDRLEN + 4, 0);
    // struct genlmsghdr { cmd: u8, version: u8, reserved: u16 }
    msg[NLMSG_HDRLEN] = WG_CMD_SET_DEVICE;
    msg[NLMSG_HDRLEN + 1] = WG_GENL_VERSION;

    push_nlattr_str(&mut msg, WGDEVICE_A_IFNAME, ifname);
    if let Some(key) = private_key {
        push_nlattr_bytes(&mut msg, WGDEVICE_A_PRIVATE_KEY, &key);
    }
    if let Some(port) = listen_port {
        push_nlattr_u16(&mut msg, WGDEVICE_A_LISTEN_PORT, port);
    }
    if !peers.is_empty() {
        let mut peers_list = Vec::with_capacity(peers.len() * 96);
        for (idx, p) in peers.iter().enumerate() {
            let mut peer_attrs = Vec::with_capacity(96);
            push_nlattr_bytes(&mut peer_attrs, WGPEER_A_PUBLIC_KEY, &p.public_key);
            let mut flags = 0u32;
            if p.remove {
                flags |= WGPEER_F_REMOVE_ME;
            } else if !p.allowed_ips.is_empty() {
                flags |= WGPEER_F_REPLACE_ALLOWEDIPS;
            }
            if flags != 0 {
                push_nlattr_u32(&mut peer_attrs, WGPEER_A_FLAGS, flags);
            }
            if let Some(ep) = p.endpoint {
                // struct sockaddr_in (16 bytes): sin_family(u16 LE), sin_port(u16 BE), sin_addr(4B), zero(8B)
                let mut sa = [0u8; 16];
                sa[0..2].copy_from_slice(&(u16::from(WIRE_AF_INET)).to_ne_bytes());
                sa[2..4].copy_from_slice(&ep.port().to_be_bytes());
                sa[4..8].copy_from_slice(&ep.ip().octets());
                push_nlattr_bytes(&mut peer_attrs, WGPEER_A_ENDPOINT, &sa);
            }
            if let Some(ka) = p.persistent_keepalive {
                push_nlattr_u16(&mut peer_attrs, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, ka);
            }
            if !p.allowed_ips.is_empty() {
                let mut aips = Vec::with_capacity(p.allowed_ips.len() * 28);
                for (aidx, (ip, cidr)) in p.allowed_ips.iter().enumerate() {
                    let mut aip = Vec::with_capacity(24);
                    push_nlattr_u16(&mut aip, WGALLOWEDIP_A_FAMILY, u16::from(WIRE_AF_INET));
                    push_nlattr_bytes(&mut aip, WGALLOWEDIP_A_IPADDR, &ip.octets());
                    push_nlattr_u8(&mut aip, WGALLOWEDIP_A_CIDR_MASK, *cidr);
                    push_nlattr_nested(&mut aips, (aidx as u16) + 1, &aip);
                }
                push_nlattr_nested(&mut peer_attrs, WGPEER_A_ALLOWEDIPS, &aips);
            }
            push_nlattr_nested(&mut peers_list, (idx as u16) + 1, &peer_attrs);
        }
        push_nlattr_nested(&mut msg, WGDEVICE_A_PEERS, &peers_list);
    }

    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg[4..6].copy_from_slice(&family_id.to_ne_bytes());
    msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&0u32.to_ne_bytes());
    msg
}

/// Pure-Rust `NETLINK_NETFILTER` client for committing atomic `nf_tables` batches.
pub struct NftNetlinkClient {
    #[cfg(target_os = "linux")]
    fd: std::os::fd::RawFd,
}

impl NftNetlinkClient {
    /// Opens a `NETLINK_NETFILTER` socket with `SOCK_CLOEXEC`.
    pub fn open() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::open_nftnetlink()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "nf_tables netlink is only supported on Linux",
            ))
        }
    }

    /// Commits a finalized `NftBatchBuilder` transaction batch to the kernel.
    pub fn commit_batch(&mut self, batch: &[u8]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::commit_nft_batch(self, batch)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = batch;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "nf_tables netlink is only supported on Linux",
            ))
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for NftNetlinkClient {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is an owned netlink socket descriptor.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

/// Pure-Rust `NETLINK_GENERIC` client for WireGuard device and peer configuration.
pub struct WireGuardNetlinkClient {
    #[cfg(target_os = "linux")]
    fd: std::os::fd::RawFd,
    #[cfg(target_os = "linux")]
    family_id: u16,
    #[cfg(target_os = "linux")]
    seq: u32,
}

impl WireGuardNetlinkClient {
    /// Opens a `NETLINK_GENERIC` socket and resolves the `wireguard` genetlink family ID.
    pub fn open() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::open_wireguard_netlink()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WireGuard genetlink is only supported on Linux",
            ))
        }
    }

    /// Mutates a WireGuard interface's device settings and/or peers via `WG_CMD_SET_DEVICE`.
    pub fn set_device(
        &mut self,
        ifname: &str,
        listen_port: Option<u16>,
        private_key: Option<[u8; 32]>,
        peers: &[WgPeerConfig],
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::wg_set_device(self, ifname, listen_port, private_key, peers)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifname, listen_port, private_key, peers);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WireGuard genetlink is only supported on Linux",
            ))
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for WireGuardNetlinkClient {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is an owned netlink socket descriptor.
            unsafe {
                libc::close(self.fd);
            }
        }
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

    /// Resolves an interface name to its kernel `ifindex` via `RTM_GETLINK`.
    pub fn find_link_index(&mut self, name: &str) -> io::Result<Option<u32>> {
        Ok(self
            .list_links()?
            .into_iter()
            .find(|l| l.name == name)
            .map(|l| l.index))
    }

    /// Creates a VXLAN link (`nolearning`) via `RTM_NEWLINK`.
    pub fn create_vxlan_link(
        &mut self,
        name: &str,
        vni: u32,
        local: Ipv4Addr,
        dst_port: u16,
        parent_ifindex: Option<u32>,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let seq = self.next_seq();
            let msg = encode_vxlan_newlink(seq, name, vni, local, dst_port, parent_ifindex);
            linux_impl::send_and_ack(self.fd, &msg)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, vni, local, dst_port, parent_ifindex);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Creates a WireGuard link via `RTM_NEWLINK`.
    pub fn create_wireguard_link(&mut self, name: &str) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let seq = self.next_seq();
            let msg = encode_wireguard_newlink(seq, name);
            linux_impl::send_and_ack(self.fd, &msg)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Sets interface MTU without altering its administrative `UP`/`DOWN` state.
    pub fn set_link_mtu(&mut self, ifindex: u32, mtu: u32) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::set_link_mtu(self, ifindex, mtu)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, mtu);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Installs or replaces an IPv4 route via `RTM_NEWROUTE`.
    pub fn replace_route_v4(
        &mut self,
        dst: Ipv4Addr,
        prefix_len: u8,
        gateway: Option<Ipv4Addr>,
        oif_index: u32,
        onlink: bool,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let seq = self.next_seq();
            let msg = encode_route_v4(seq, false, dst, prefix_len, gateway, oif_index, onlink);
            linux_impl::send_and_ack(self.fd, &msg)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (dst, prefix_len, gateway, oif_index, onlink);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Removes an IPv4 route via `RTM_DELROUTE`.
    pub fn delete_route_v4(
        &mut self,
        dst: Ipv4Addr,
        prefix_len: u8,
        oif_index: u32,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let seq = self.next_seq();
            let msg = encode_route_v4(seq, true, dst, prefix_len, None, oif_index, false);
            linux_impl::send_and_ack(self.fd, &msg)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (dst, prefix_len, oif_index);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Installs or replaces a permanent IPv4 neighbor (ARP) entry via `RTM_NEWNEIGH`.
    pub fn replace_neigh_v4(&mut self, ifindex: u32, ip: Ipv4Addr, mac: [u8; 6]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let seq = self.next_seq();
            let msg = encode_neigh_v4(seq, false, ifindex, ip, Some(mac));
            linux_impl::send_and_ack(self.fd, &msg)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, ip, mac);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Deletes an IPv4 neighbor entry via `RTM_DELNEIGH`.
    pub fn delete_neigh_v4(&mut self, ifindex: u32, ip: Ipv4Addr) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let seq = self.next_seq();
            let msg = encode_neigh_v4(seq, true, ifindex, ip, None);
            linux_impl::send_and_ack(self.fd, &msg)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, ip);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Installs, replaces, or appends a VXLAN `AF_BRIDGE` FDB entry via `RTM_NEWNEIGH`.
    pub fn replace_fdb_v4(
        &mut self,
        ifindex: u32,
        mac: [u8; 6],
        dst_ip: Ipv4Addr,
        append: bool,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let seq = self.next_seq();
            let msg = encode_fdb_v4(seq, false, append, ifindex, mac, dst_ip);
            linux_impl::send_and_ack(self.fd, &msg)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, mac, dst_ip, append);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    /// Deletes a VXLAN `AF_BRIDGE` FDB entry via `RTM_DELNEIGH`.
    pub fn delete_fdb_v4(
        &mut self,
        ifindex: u32,
        mac: [u8; 6],
        dst_ip: Ipv4Addr,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let seq = self.next_seq();
            let msg = encode_fdb_v4(seq, true, false, ifindex, mac, dst_ip);
            linux_impl::send_and_ack(self.fd, &msg)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, mac, dst_ip);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rtnetlink is only supported on Linux",
            ))
        }
    }

    #[cfg(target_os = "linux")]
    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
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

    pub(super) fn send_and_ack(fd: RawFd, msg: &[u8]) -> io::Result<()> {
        send_to_kernel(fd, msg)?;
        let mut buf = [0u8; 4096];
        let n = recv_reply(fd, &mut buf)?;
        if n >= NLMSG_HDRLEN + 4 && read_u16_ne(&buf[4..6]) == NLMSG_ERROR {
            let errno = -read_i32_ne(&buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 4]);
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(errno));
            }
            return Ok(());
        }
        Err(io::Error::other("unexpected netlink reply"))
    }

    pub(super) fn set_link_mtu(
        client: &mut RtNetlinkClient,
        ifindex: u32,
        mtu: u32,
    ) -> io::Result<()> {
        let seq = client.next_seq();
        let mut msg = Vec::with_capacity(NLMSG_HDRLEN + IFINFOMSG_LEN + 12);
        msg.resize(NLMSG_HDRLEN + IFINFOMSG_LEN, 0);
        msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&(ifindex as i32).to_ne_bytes());
        push_nlattr_u32(&mut msg, IFLA_MTU, mtu);
        let total_len = msg.len() as u32;
        msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
        msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
        msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        msg[8..12].copy_from_slice(&seq.to_ne_bytes());
        msg[12..16].copy_from_slice(&0u32.to_ne_bytes());
        send_and_ack(client.fd, &msg)
    }

    pub(super) fn open_nftnetlink() -> io::Result<NftNetlinkClient> {
        let fd = open_netlink_socket(libc::NETLINK_NETFILTER)?;
        Ok(NftNetlinkClient { fd })
    }

    pub(super) fn commit_nft_batch(client: &mut NftNetlinkClient, batch: &[u8]) -> io::Result<()> {
        send_to_kernel(client.fd, batch)?;
        // Count how many messages requested NLM_F_ACK and drain replies.
        let mut expected_acks = 0usize;
        let mut offset = 0usize;
        while offset + NLMSG_HDRLEN <= batch.len() {
            let len = read_u32_ne(&batch[offset..offset + 4]) as usize;
            let flags = read_u16_ne(&batch[offset + 6..offset + 8]);
            if len < NLMSG_HDRLEN || offset + len > batch.len() {
                break;
            }
            if (flags & NLM_F_ACK) != 0 {
                expected_acks += 1;
            }
            offset += nlmsg_align(len);
        }
        let mut buf = vec![0u8; 16 * 1024];
        let mut seen = 0usize;
        while seen < expected_acks {
            let n = recv_reply(client.fd, &mut buf)?;
            let mut pos = 0usize;
            while pos + NLMSG_HDRLEN <= n {
                let len = read_u32_ne(&buf[pos..pos + 4]) as usize;
                let ty = read_u16_ne(&buf[pos + 4..pos + 6]);
                if len < NLMSG_HDRLEN || pos + len > n {
                    break;
                }
                if ty == NLMSG_ERROR && len >= NLMSG_HDRLEN + 4 {
                    let errno = -read_i32_ne(&buf[pos + NLMSG_HDRLEN..pos + NLMSG_HDRLEN + 4]);
                    if errno != 0 {
                        return Err(io::Error::from_raw_os_error(errno));
                    }
                    seen += 1;
                }
                pos += nlmsg_align(len);
            }
        }
        Ok(())
    }

    pub(super) fn open_wireguard_netlink() -> io::Result<WireGuardNetlinkClient> {
        const GENL_ID_CTRL: u16 = 0x10;
        const CTRL_CMD_GETFAMILY: u8 = 3;
        const CTRL_ATTR_FAMILY_ID: u16 = 1;
        const CTRL_ATTR_FAMILY_NAME: u16 = 2;

        let fd = open_netlink_socket(libc::NETLINK_GENERIC)?;
        let mut req = Vec::with_capacity(NLMSG_HDRLEN + 4 + 24);
        req.resize(NLMSG_HDRLEN + 4, 0);
        req[NLMSG_HDRLEN] = CTRL_CMD_GETFAMILY;
        req[NLMSG_HDRLEN + 1] = 1;
        push_nlattr_str(&mut req, CTRL_ATTR_FAMILY_NAME, "wireguard");
        let total_len = req.len() as u32;
        req[0..4].copy_from_slice(&total_len.to_ne_bytes());
        req[4..6].copy_from_slice(&GENL_ID_CTRL.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes());
        req[12..16].copy_from_slice(&0u32.to_ne_bytes());

        if let Err(e) = send_to_kernel(fd, &req) {
            unsafe { libc::close(fd) };
            return Err(e);
        }
        let mut buf = [0u8; 4096];
        let n = match recv_reply(fd, &mut buf) {
            Ok(n) => n,
            Err(e) => {
                unsafe { libc::close(fd) };
                return Err(e);
            }
        };
        if n >= NLMSG_HDRLEN + 4 && read_u16_ne(&buf[4..6]) == NLMSG_ERROR {
            let errno = -read_i32_ne(&buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 4]);
            unsafe { libc::close(fd) };
            return Err(io::Error::from_raw_os_error(errno));
        }
        let mut family_id: Option<u16> = None;
        if n >= NLMSG_HDRLEN + 4 {
            parse_attrs(&buf[NLMSG_HDRLEN + 4..n], |ty, data| {
                if ty == CTRL_ATTR_FAMILY_ID && data.len() >= 2 {
                    family_id = Some(read_u16_ne(&data[0..2]));
                }
            });
        }
        match family_id {
            Some(id) => Ok(WireGuardNetlinkClient {
                fd,
                family_id: id,
                seq: 2,
            }),
            None => {
                unsafe { libc::close(fd) };
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "wireguard genetlink family not available",
                ))
            }
        }
    }

    pub(super) fn wg_set_device(
        client: &mut WireGuardNetlinkClient,
        ifname: &str,
        listen_port: Option<u16>,
        private_key: Option<[u8; 32]>,
        peers: &[WgPeerConfig],
    ) -> io::Result<()> {
        let seq = client.seq;
        client.seq = client.seq.wrapping_add(1);
        let msg = encode_wg_set_device(
            seq,
            client.family_id,
            ifname,
            listen_port,
            private_key,
            peers,
        );
        send_and_ack(client.fd, &msg)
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

    #[test]
    fn nft_batch_builder_encodes_base_chains_dnat_and_masquerade() {
        let mut builder = NftBatchBuilder::new(100);
        builder
            .add_table(NFPROTO_IPV4, "tachyk_nat")
            .add_base_chain(
                NFPROTO_IPV4,
                "tachyk_nat",
                "prerouting",
                "nat",
                NF_INET_PRE_ROUTING,
                NF_IP_PRI_NAT_DST,
            )
            .add_base_chain(
                NFPROTO_IPV4,
                "tachyk_nat",
                "postrouting",
                "nat",
                NF_INET_POST_ROUTING,
                NF_IP_PRI_NAT_SRC,
            )
            .add_dnat_rule_v4(
                NFPROTO_IPV4,
                "tachyk_nat",
                "prerouting",
                Some(Ipv4Addr::new(10, 96, 0, 10)),
                17,
                53,
                Ipv4Addr::LOCALHOST,
                5353,
            )
            .add_masquerade_rule(NFPROTO_IPV4, "tachyk_nat", "postrouting", 0x4000);
        let buf = builder.finish();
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
                (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN,
                (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE,
                (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE,
                NFNL_MSG_BATCH_END,
            ]
        );
    }

    #[test]
    fn rtnetlink_and_wireguard_wire_encoders_are_aligned_and_well_formed() {
        let vxlan = encode_vxlan_newlink(
            1,
            "tachyk-vxlan0",
            1,
            Ipv4Addr::new(10, 0, 0, 1),
            4789,
            Some(2),
        );
        assert_eq!(vxlan.len() % 4, 0);
        assert_eq!(
            u32::from_ne_bytes(vxlan[0..4].try_into().unwrap()) as usize,
            vxlan.len()
        );
        assert_eq!(
            u16::from_ne_bytes(vxlan[4..6].try_into().unwrap()),
            WIRE_RTM_NEWLINK
        );

        let wg_link = encode_wireguard_newlink(2, "tachyk-wg0");
        assert_eq!(wg_link.len() % 4, 0);
        assert_eq!(
            u16::from_ne_bytes(wg_link[4..6].try_into().unwrap()),
            WIRE_RTM_NEWLINK
        );

        let route = encode_route_v4(
            3,
            false,
            Ipv4Addr::new(10, 244, 1, 0),
            24,
            Some(Ipv4Addr::new(10, 244, 1, 1)),
            5,
            true,
        );
        assert_eq!(route.len() % 4, 0);
        assert_eq!(
            u16::from_ne_bytes(route[4..6].try_into().unwrap()),
            WIRE_RTM_NEWROUTE
        );

        let del_route = encode_route_v4(4, true, Ipv4Addr::new(10, 244, 1, 0), 24, None, 5, false);
        assert_eq!(
            u16::from_ne_bytes(del_route[4..6].try_into().unwrap()),
            WIRE_RTM_DELROUTE
        );

        let neigh = encode_neigh_v4(
            5,
            false,
            5,
            Ipv4Addr::new(10, 244, 1, 1),
            Some([0x6e, 0x74, 0x0a, 0xf4, 0x01, 0x00]),
        );
        assert_eq!(neigh.len() % 4, 0);
        assert_eq!(
            u16::from_ne_bytes(neigh[4..6].try_into().unwrap()),
            WIRE_RTM_NEWNEIGH
        );

        let fdb = encode_fdb_v4(6, false, true, 5, [0; 6], Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(fdb.len() % 4, 0);
        assert_eq!(
            u16::from_ne_bytes(fdb[4..6].try_into().unwrap()),
            WIRE_RTM_NEWNEIGH
        );

        // Standard 32-byte base64 key decoding + WG_CMD_SET_DEVICE wire encoding
        let raw_key = decode_base64_32("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        assert_eq!(raw_key, [0u8; 32]);
        assert!(decode_base64_32("not-a-valid-key").is_none());

        let wg_msg = encode_wg_set_device(
            7,
            30,
            "tachyk-wg0",
            Some(51820),
            Some([1u8; 32]),
            &[WgPeerConfig {
                public_key: [2u8; 32],
                endpoint: Some(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 51820)),
                allowed_ips: vec![(Ipv4Addr::new(10, 244, 1, 0), 24)],
                persistent_keepalive: Some(25),
                remove: false,
            }],
        );
        assert_eq!(wg_msg.len() % 4, 0);
        assert_eq!(
            u32::from_ne_bytes(wg_msg[0..4].try_into().unwrap()) as usize,
            wg_msg.len()
        );
        assert_eq!(u16::from_ne_bytes(wg_msg[4..6].try_into().unwrap()), 30);
    }
}
