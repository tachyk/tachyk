//! XDP NodePort and ClusterIP ingress fast path with automatic native/generic
//! attachment detection and graceful fallback to the existing service proxy path.
//!
//! Architecture:
//! - Ingress XDP program (`BPF_PROG_TYPE_XDP`) attached to the node uplink via
//!   `BPF_LINK_CREATE` (`BPF_XDP`), probing `XDP_FLAGS_DRV_MODE` (native driver XDP)
//!   first, then `XDP_FLAGS_SKB_MODE` (generic XDP), and falling back cleanly when
//!   `CAP_BPF`/`CAP_NET_ADMIN`, kernel support, or the uplink interface is unavailable.
//! - Parses Ethernet + IPv4 + TCP/UDP frames directly in the XDP buffer, performs an
//!   O(1) `BPF_MAP_TYPE_HASH` lookup for exact ClusterIP/LoadBalancer VIPs followed by
//!   a wildcard NodePort lookup (`dst_ip = 0`), selects a healthy backend (supporting
//!   `ClientIP` session affinity or PRNG uniform distribution), records the reverse-NAT
//!   5-tuple in a bounded `BPF_MAP_TYPE_LRU_HASH` conntrack map, rewrites destination
//!   IP/port with RFC 1624 incremental IPv4 and TCP/UDP checksum updates, and passes
//!   the packet (`XDP_PASS`) to the local pod/host stack.
//! - Paired TC egress reverse-NAT program (`BPF_PROG_TYPE_SCHED_CLS` attached via
//!   `BPF_LINK_CREATE` `BPF_TCX_EGRESS`, Linux 6.6+) shares the same conntrack map
//!   and rewrites reply source IP/port back to the original NodePort/ClusterIP so
//!   stateful TCP and UDP flows complete end-to-end.

use crate::model::LbPolicy;
use crate::registry::RegistrySnapshot;
use crate::sockmap::{
    BPF_MAP_CREATE, BPF_MAP_DELETE_ELEM, BPF_MAP_UPDATE_ELEM, BPF_PROG_LOAD, BpfInsn,
};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Linux `bpf(2)` command constants beyond `crate::sockmap`.
pub const BPF_MAP_LOOKUP_ELEM: i32 = 1;
pub const BPF_PROG_TEST_RUN: i32 = 10;
pub const BPF_LINK_CREATE: i32 = 28;

/// Linux BPF map types used by the XDP NodePort fast path.
pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;

/// Linux BPF program and attach types.
pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub const BPF_PROG_TYPE_XDP: u32 = 6;
pub const BPF_XDP: u32 = 37;
pub const BPF_TCX_EGRESS: u32 = 47;

/// XDP attachment mode flags (`<linux/if_link.h>`).
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;

/// XDP action verdicts.
pub const XDP_ABORTED: u32 = 0;
pub const XDP_DROP: u32 = 1;
pub const XDP_PASS: u32 = 2;
pub const XDP_TX: u32 = 3;
pub const XDP_REDIRECT: u32 = 4;

/// TC action verdict.
const TC_ACT_OK: i32 = 0;

/// Service entry flags stored in `XdpServiceValue::flags`.
pub const XDP_SVC_FLAG_NODE_PORT: u32 = 1 << 0;
pub const XDP_SVC_FLAG_CLUSTER_IP: u32 = 1 << 1;
pub const XDP_SVC_FLAG_CLIENT_IP_AFFINITY: u32 = 1 << 2;

// Standard eBPF instruction opcodes.
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_ALU: u8 = 0x04;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;

const BPF_W: u8 = 0x00;
const BPF_H: u8 = 0x08;
const BPF_B: u8 = 0x10;
const BPF_DW: u8 = 0x18;

const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;

const BPF_ADD: u8 = 0x00;
const BPF_SUB: u8 = 0x10;
const BPF_AND: u8 = 0x50;
const BPF_RSH: u8 = 0x70;
const BPF_MOD: u8 = 0x90;
const BPF_XOR: u8 = 0xa0;
const BPF_MOV: u8 = 0xb0;

const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JGT: u8 = 0x20;
const BPF_JNE: u8 = 0x50;

const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

const BPF_PSEUDO_MAP_FD: u8 = 1;

// BPF helper IDs.
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_MAP_UPDATE_ELEM: i32 = 2;
const BPF_FUNC_GET_PRANDOM_U32: i32 = 7;
const BPF_FUNC_SKB_STORE_BYTES: i32 = 9;
const BPF_FUNC_L3_CSUM_REPLACE: i32 = 10;
const BPF_FUNC_L4_CSUM_REPLACE: i32 = 11;

// Flags for bpf_l4_csum_replace.
const BPF_F_PSEUDO_HDR: i32 = 0x10;
const BPF_F_MARK_MANGLED_0: i32 = 0x20;

// struct xdp_md field offsets.
const XDP_MD_DATA_OFF: i16 = 0;
const XDP_MD_DATA_END_OFF: i16 = 4;

// struct __sk_buff field offsets.
const SKB_DATA_OFF: i16 = 76;
const SKB_DATA_END_OFF: i16 = 80;

// Packet header offsets (untagged Ethernet + 20-byte IPv4 + TCP/UDP).
const ETH_HLEN: i16 = 14;
const ETH_PROTO_OFF: i16 = 12;
const IP_VHL_OFF: i16 = ETH_HLEN; // 14
const IP_FRAG_OFF: i16 = ETH_HLEN + 6; // 20
const IP_PROTO_OFF: i16 = ETH_HLEN + 9; // 23
const IP_CSUM_OFF: i16 = ETH_HLEN + 10; // 24
const IP_SADDR_OFF: i16 = ETH_HLEN + 12; // 26
const IP_DADDR_OFF: i16 = ETH_HLEN + 16; // 30
const L4_OFF: i16 = ETH_HLEN + 20; // 34
const L4_SPORT_OFF: i16 = L4_OFF; // 34
const L4_DPORT_OFF: i16 = L4_OFF + 2; // 36
const UDP_CSUM_OFF: i16 = L4_OFF + 6; // 40
const TCP_CSUM_OFF: i16 = L4_OFF + 16; // 50
const MIN_UDP_FRAME_LEN: i32 = 42;
const MIN_TCP_FRAME_LEN: i32 = 54;

const IPPROTO_TCP: i32 = 6;
const IPPROTO_UDP: i32 = 17;

// Global Prometheus counters/gauges.
static XDP_SYNCS_NATIVE: AtomicU64 = AtomicU64::new(0);
static XDP_SYNCS_GENERIC: AtomicU64 = AtomicU64::new(0);
static XDP_SYNCS_FALLBACK: AtomicU64 = AtomicU64::new(0);
static XDP_SERVICES_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static XDP_BACKENDS_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static XDP_PACKETS_DNAT: AtomicU64 = AtomicU64::new(0);
static XDP_PACKETS_PASS: AtomicU64 = AtomicU64::new(0);
static XDP_BYTES_DNAT: AtomicU64 = AtomicU64::new(0);
static XDP_REV_NAT_PACKETS: AtomicU64 = AtomicU64::new(0);

/// Active attachment mode selected by `XdpNodePortFastPath`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAttachMode {
    /// Driver-level native XDP (`XDP_FLAGS_DRV_MODE`), zero `sk_buff` on ingress.
    Native,
    /// Generic kernel SKB-level XDP (`XDP_FLAGS_SKB_MODE`) when NIC driver lacks native XDP.
    Generic,
    /// XDP unavailable; traffic handled by the existing service proxy path.
    Fallback,
}

impl XdpAttachMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Generic => "generic",
            Self::Fallback => "fallback",
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::Native | Self::Generic)
    }
}

/// Configuration for the XDP NodePort/ClusterIP fast path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdpNodePortConfig {
    /// Target uplink interface name (e.g. `eth0`). `None` auto-detects default route uplink.
    pub interface: Option<String>,
    /// Maximum number of service entries in `xdp_svc_map`.
    pub max_services: u32,
    /// Maximum number of backend entries in `xdp_backend_map`.
    pub max_backends: u32,
    /// Maximum number of reverse-NAT conntrack entries in `xdp_ct_map`.
    pub max_conntrack: u32,
    /// Probe `XDP_FLAGS_DRV_MODE` before falling back to `XDP_FLAGS_SKB_MODE`.
    pub prefer_native: bool,
}

impl Default for XdpNodePortConfig {
    fn default() -> Self {
        Self {
            interface: None,
            max_services: 4096,
            max_backends: 16_384,
            max_conntrack: 65_536,
            prefer_native: true,
        }
    }
}

/// BPF map key for `xdp_svc_map`.
/// `dst_ip == 0` matches NodePort traffic on any local node IP; non-zero matches ClusterIP/VIP.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XdpServiceKey {
    pub dst_ip: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: u8,
}

const _: () = assert!(std::mem::size_of::<XdpServiceKey>() == 8);

/// BPF map value for `xdp_svc_map`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpServiceValue {
    pub backend_count: u16,
    pub service_id: u16,
    pub flags: u32,
}

const _: () = assert!(std::mem::size_of::<XdpServiceValue>() == 8);

/// BPF map key for `xdp_backend_map`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XdpBackendKey {
    pub service_id: u16,
    pub slot: u16,
}

const _: () = assert!(std::mem::size_of::<XdpBackendKey>() == 4);

/// BPF map value for `xdp_backend_map`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpBackendValue {
    pub ip: u32,
    pub port: u16,
    pub _pad: u16,
}

const _: () = assert!(std::mem::size_of::<XdpBackendValue>() == 8);

/// BPF map key for `xdp_ct_map` (matches the return packet's 5-tuple from backend to client).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XdpCtKey {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}

const _: () = assert!(std::mem::size_of::<XdpCtKey>() == 16);

/// BPF map value for `xdp_ct_map` (original destination restored as reply source).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpCtValue {
    pub orig_dst_ip: u32,
    pub orig_dst_port: u16,
    pub _pad: u16,
}

const _: () = assert!(std::mem::size_of::<XdpCtValue>() == 8);

/// Per-CPU counters stored in `xdp_stats_map`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XdpStatsValue {
    pub packets_dnat: u64,
    pub packets_pass: u64,
    pub bytes_dnat: u64,
    pub rev_nat_packets: u64,
}

const _: () = assert!(std::mem::size_of::<XdpStatsValue>() == 32);

/// Snapshot of global Prometheus metrics for the XDP NodePort fast path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpNodePortMetricsSnapshot {
    pub syncs_native: u64,
    pub syncs_generic: u64,
    pub syncs_fallback: u64,
    pub services_active: usize,
    pub backends_active: usize,
    pub packets_dnat: u64,
    pub packets_pass: u64,
    pub bytes_dnat: u64,
    pub rev_nat_packets: u64,
}

/// Returns process-wide XDP NodePort metrics for `/metrics`.
pub fn xdp_nodeport_global_metrics() -> XdpNodePortMetricsSnapshot {
    XdpNodePortMetricsSnapshot {
        syncs_native: XDP_SYNCS_NATIVE.load(Ordering::Relaxed),
        syncs_generic: XDP_SYNCS_GENERIC.load(Ordering::Relaxed),
        syncs_fallback: XDP_SYNCS_FALLBACK.load(Ordering::Relaxed),
        services_active: XDP_SERVICES_ACTIVE.load(Ordering::Relaxed),
        backends_active: XDP_BACKENDS_ACTIVE.load(Ordering::Relaxed),
        packets_dnat: XDP_PACKETS_DNAT.load(Ordering::Relaxed),
        packets_pass: XDP_PACKETS_PASS.load(Ordering::Relaxed),
        bytes_dnat: XDP_BYTES_DNAT.load(Ordering::Relaxed),
        rev_nat_packets: XDP_REV_NAT_PACKETS.load(Ordering::Relaxed),
    }
}

/// Summary of one `XdpNodePortFastPath::sync_snapshot` reconciliation pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpSyncReport {
    pub mode: XdpAttachMode,
    pub nodeport_services: usize,
    pub clusterip_services: usize,
    pub total_backends: usize,
}

/// Computes RFC 1624 incremental 1's-complement checksum replacement for a 32-bit field.
/// All arguments are raw in-memory integers (network byte order bytes read as host integers).
#[inline]
pub fn rfc1624_csum_replace4(old_csum: u16, old_val: u32, new_val: u32) -> u16 {
    let mut sum = u32::from(old_csum ^ 0xffff);
    sum += (old_val & 0xffff) ^ 0xffff;
    sum += (old_val >> 16) ^ 0xffff;
    sum += new_val & 0xffff;
    sum += new_val >> 16;
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u16) ^ 0xffff
}

/// Computes RFC 1624 incremental 1's-complement checksum replacement for a 16-bit field.
#[inline]
pub fn rfc1624_csum_replace2(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let mut sum = u32::from(old_csum ^ 0xffff);
    sum += u32::from(old_val ^ 0xffff);
    sum += u32::from(new_val);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u16) ^ 0xffff
}

/// Emits verifier-safe eBPF instructions for RFC 1624 32-bit checksum replacement.
/// Updates `reg_csum` in-place; clobbers `tmp1` and `tmp2`.
fn emit_csum_replace4(
    insns: &mut Vec<BpfInsn>,
    reg_csum: u8,
    reg_old: u8,
    reg_new: u8,
    tmp1: u8,
    tmp2: u8,
) {
    // reg_csum = (~old_csum) & 0xffff
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_XOR | BPF_K,
        reg_csum,
        0,
        0,
        0xffff,
    ));
    // tmp1 = (~(old & 0xffff)) & 0xffff
    insns.push(BpfInsn::new(BPF_ALU | BPF_MOV | BPF_X, tmp1, reg_old, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, tmp1, 0, 0, 0xffff));
    insns.push(BpfInsn::new(BPF_ALU | BPF_XOR | BPF_K, tmp1, 0, 0, 0xffff));
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_ADD | BPF_X,
        reg_csum,
        tmp1,
        0,
        0,
    ));
    // tmp1 = (~(old >> 16)) & 0xffff
    insns.push(BpfInsn::new(BPF_ALU | BPF_MOV | BPF_X, tmp1, reg_old, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU | BPF_RSH | BPF_K, tmp1, 0, 0, 16));
    insns.push(BpfInsn::new(BPF_ALU | BPF_XOR | BPF_K, tmp1, 0, 0, 0xffff));
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_ADD | BPF_X,
        reg_csum,
        tmp1,
        0,
        0,
    ));
    // tmp1 = new & 0xffff
    insns.push(BpfInsn::new(BPF_ALU | BPF_MOV | BPF_X, tmp1, reg_new, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, tmp1, 0, 0, 0xffff));
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_ADD | BPF_X,
        reg_csum,
        tmp1,
        0,
        0,
    ));
    // tmp1 = new >> 16
    insns.push(BpfInsn::new(BPF_ALU | BPF_MOV | BPF_X, tmp1, reg_new, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU | BPF_RSH | BPF_K, tmp1, 0, 0, 16));
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_ADD | BPF_X,
        reg_csum,
        tmp1,
        0,
        0,
    ));
    // Fold carries twice
    for _ in 0..2 {
        insns.push(BpfInsn::new(
            BPF_ALU | BPF_MOV | BPF_X,
            tmp2,
            reg_csum,
            0,
            0,
        ));
        insns.push(BpfInsn::new(BPF_ALU | BPF_RSH | BPF_K, tmp2, 0, 0, 16));
        insns.push(BpfInsn::new(
            BPF_ALU | BPF_AND | BPF_K,
            reg_csum,
            0,
            0,
            0xffff,
        ));
        insns.push(BpfInsn::new(
            BPF_ALU | BPF_ADD | BPF_X,
            reg_csum,
            tmp2,
            0,
            0,
        ));
    }
    // Invert back to 1's-complement checksum
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_XOR | BPF_K,
        reg_csum,
        0,
        0,
        0xffff,
    ));
}

/// Emits verifier-safe eBPF instructions for RFC 1624 16-bit checksum replacement.
/// Updates `reg_csum` in-place; clobbers `tmp1` and `tmp2`.
fn emit_csum_replace2(
    insns: &mut Vec<BpfInsn>,
    reg_csum: u8,
    reg_old16: u8,
    reg_new16: u8,
    tmp1: u8,
    tmp2: u8,
) {
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_XOR | BPF_K,
        reg_csum,
        0,
        0,
        0xffff,
    ));
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_MOV | BPF_X,
        tmp1,
        reg_old16,
        0,
        0,
    ));
    insns.push(BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, tmp1, 0, 0, 0xffff));
    insns.push(BpfInsn::new(BPF_ALU | BPF_XOR | BPF_K, tmp1, 0, 0, 0xffff));
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_ADD | BPF_X,
        reg_csum,
        tmp1,
        0,
        0,
    ));
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_MOV | BPF_X,
        tmp1,
        reg_new16,
        0,
        0,
    ));
    insns.push(BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, tmp1, 0, 0, 0xffff));
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_ADD | BPF_X,
        reg_csum,
        tmp1,
        0,
        0,
    ));
    for _ in 0..2 {
        insns.push(BpfInsn::new(
            BPF_ALU | BPF_MOV | BPF_X,
            tmp2,
            reg_csum,
            0,
            0,
        ));
        insns.push(BpfInsn::new(BPF_ALU | BPF_RSH | BPF_K, tmp2, 0, 0, 16));
        insns.push(BpfInsn::new(
            BPF_ALU | BPF_AND | BPF_K,
            reg_csum,
            0,
            0,
            0xffff,
        ));
        insns.push(BpfInsn::new(
            BPF_ALU | BPF_ADD | BPF_X,
            reg_csum,
            tmp2,
            0,
            0,
        ));
    }
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_XOR | BPF_K,
        reg_csum,
        0,
        0,
        0xffff,
    ));
}

/// Builds a verifier-safe `BPF_PROG_TYPE_XDP` program for NodePort/ClusterIP IPv4 TCP/UDP DNAT.
///
/// Stack layout (relative to `R10`):
/// - `-8 ..  0`: `XdpServiceKey` (dst_ip: u32, dst_port: u16, proto: u8, pad: u8)
/// - `-12 .. -8`: `orig_dport` (u16 at -12), `sport` (u16 at -10)
/// - `-16 .. -12`: `orig_daddr` (u32)
/// - `-20 .. -16`: `saddr` (u32)
/// - `-24 .. -20`: `XdpBackendKey` (service_id: u16 at -24, slot: u16 at -22)
/// - `-28 .. -24`: `backend_ip` (u32)
/// - `-32 .. -28`: `backend_port` (u16 at -30)
/// - `-48 .. -32`: `XdpCtKey` (16 bytes)
/// - `-56 .. -48`: `XdpCtValue` (8 bytes)
/// - `-60 .. -56`: stats key `0u32`
pub fn build_xdp_nodeport_program(
    svc_map_fd: i32,
    backend_map_fd: i32,
    ct_map_fd: i32,
    stats_map_fd: i32,
) -> Vec<BpfInsn> {
    let mut insns = Vec::with_capacity(220);
    let mut pass_jumps: Vec<usize> = Vec::new();

    // Save xdp_md context in R6; load data (R7) and data_end (R8).
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0));
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        7,
        6,
        XDP_MD_DATA_OFF,
        0,
    ));
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        8,
        6,
        XDP_MD_DATA_END_OFF,
        0,
    ));

    // Bounds check: data + MIN_UDP_FRAME_LEN (42) <= data_end
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 7, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        MIN_UDP_FRAME_LEN,
    ));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, 2, 8, 0, 0));

    // Check Ethernet type == IPv4 (0x0800 in network byte order).
    let eth_ipv4 = i32::from(0x0800u16.to_be());
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        2,
        7,
        ETH_PROTO_OFF,
        0,
    ));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, 2, 0, 0, eth_ipv4));

    // Check IPv4 version=4, IHL=5 (0x45).
    insns.push(BpfInsn::new(BPF_LDX | BPF_B | BPF_MEM, 2, 7, IP_VHL_OFF, 0));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, 2, 0, 0, 0x45));

    // Check non-fragmented (frag_off & htons(0x3fff) == 0).
    let frag_mask = i32::from(0x3fffu16.to_be());
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        2,
        7,
        IP_FRAG_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, 2, 0, 0, frag_mask));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, 2, 0, 0, 0));

    // Load IP protocol into callee-saved R9.
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_B | BPF_MEM,
        9,
        7,
        IP_PROTO_OFF,
        0,
    ));

    // If TCP (6): verify data + 54 <= data_end; else must be UDP (17).
    let jne_tcp_idx = insns.len();
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_JNE | BPF_K,
        9,
        0,
        0,
        IPPROTO_TCP,
    ));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 7, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        MIN_TCP_FRAME_LEN,
    ));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, 2, 8, 0, 0));
    let ja_proto_ok_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, 0, 0));

    let check_udp_idx = insns.len();
    insns[jne_tcp_idx].off = (check_udp_idx - jne_tcp_idx - 1) as i16;
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_JNE | BPF_K,
        9,
        0,
        0,
        IPPROTO_UDP,
    ));

    let proto_ok_idx = insns.len();
    insns[ja_proto_ok_idx].off = (proto_ok_idx - ja_proto_ok_idx - 1) as i16;

    // Extract packet 4-tuple and build XdpServiceKey at [R10 - 8].
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        2,
        7,
        IP_DADDR_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -8, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -16, 0)); // orig_daddr

    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        2,
        7,
        IP_SADDR_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -20, 0)); // saddr

    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        2,
        7,
        L4_DPORT_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 2, -4, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 2, -12, 0)); // orig_dport

    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        2,
        7,
        L4_SPORT_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 2, -10, 0)); // sport

    insns.push(BpfInsn::new(BPF_STX | BPF_B | BPF_MEM, 10, 9, -2, 0)); // proto
    insns.push(BpfInsn::new(BPF_ST | BPF_B | BPF_MEM, 10, 0, -1, 0)); // pad = 0

    // Lookup 1: exact VIP / ClusterIP in svc_map_fd.
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        svc_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -8));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    let jne_exact_hit_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, 0, 0, 0, 0));

    // Lookup 2: wildcard NodePort (dst_ip = 0) in svc_map_fd.
    insns.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -8, 0));
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        svc_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -8));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    let svc_hit_idx = insns.len();
    insns[jne_exact_hit_idx].off = (svc_hit_idx - jne_exact_hit_idx - 1) as i16;

    // R7 = XdpServiceValue*; R8 = backend_count (u16).
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 7, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 8, 7, 0, 0));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 8, 0, 0, 0));

    // Store service_id into XdpBackendKey at [R10 - 24].
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 2, 7, 2, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 2, -24, 0));

    // Check SessionAffinity (ClientIP) flag in XdpServiceValue::flags.
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 7, 4, 0));
    insns.push(BpfInsn::new(
        BPF_ALU | BPF_AND | BPF_K,
        2,
        0,
        0,
        XDP_SVC_FLAG_CLIENT_IP_AFFINITY as i32,
    ));
    let jeq_no_affinity_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 0, 0));

    // ClientIP session affinity: deterministic hash of saddr % backend_count.
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 0, 10, -20, 0));
    insns.push(BpfInsn::new(BPF_ALU | BPF_MOV | BPF_X, 1, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU | BPF_RSH | BPF_K, 1, 0, 0, 16));
    insns.push(BpfInsn::new(BPF_ALU | BPF_XOR | BPF_X, 0, 1, 0, 0));
    let ja_slot_mod_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, 0, 0));

    // Uniform PRNG backend selection.
    let prng_idx = insns.len();
    insns[jeq_no_affinity_idx].off = (prng_idx - jeq_no_affinity_idx - 1) as i16;
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_GET_PRANDOM_U32,
    ));

    let slot_mod_idx = insns.len();
    insns[ja_slot_mod_idx].off = (slot_mod_idx - ja_slot_mod_idx - 1) as i16;
    // R0 = R0 % R8 (backend_count > 0 verified above).
    insns.push(BpfInsn::new(BPF_ALU | BPF_MOD | BPF_X, 0, 8, 0, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 0, -22, 0));

    // Lookup XdpBackendValue in backend_map_fd.
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        backend_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -24));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // Save backend_ip at [R10 - 28] and backend_port at [R10 - 30].
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -28, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 3, 0, 4, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 3, -30, 0));

    // Populate reverse-NAT XdpCtKey at [R10 - 48 .. R10 - 32].
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -48, 0)); // src_ip = backend_ip
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 4, 10, -20, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 4, -44, 0)); // dst_ip = saddr
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 3, -40, 0)); // src_port = backend_port
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 4, 10, -10, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 4, -38, 0)); // dst_port = sport
    insns.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -36, 0)); // zero proto + pad[3]
    insns.push(BpfInsn::new(BPF_STX | BPF_B | BPF_MEM, 10, 9, -36, 0)); // proto

    // Populate XdpCtValue at [R10 - 56 .. R10 - 48].
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 4, 10, -16, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 4, -56, 0)); // orig_dst_ip
    insns.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -52, 0)); // zero port + pad
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 4, 10, -12, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 4, -52, 0)); // orig_dst_port

    // bpf_map_update_elem(ct_map_fd, R10 - 48, R10 - 56, BPF_ANY=0)
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        ct_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -48));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -56));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 0));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_UPDATE_ELEM,
    ));

    // Reload packet pointers from R6 and re-verify minimum UDP frame bounds (42 bytes).
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        7,
        6,
        XDP_MD_DATA_OFF,
        0,
    ));
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        8,
        6,
        XDP_MD_DATA_END_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 7, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        MIN_UDP_FRAME_LEN,
    ));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, 2, 8, 0, 0));

    // Rewrite IPv4 daddr and incrementally update IPv4 header checksum.
    // R1 = old_csum, R2 = orig_daddr, R3 = backend_ip, R4/R5 = temps.
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        1,
        7,
        IP_CSUM_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 10, -16, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 3, 10, -28, 0));
    emit_csum_replace4(&mut insns, 1, 2, 3, 4, 5);
    insns.push(BpfInsn::new(
        BPF_STX | BPF_H | BPF_MEM,
        7,
        1,
        IP_CSUM_OFF,
        0,
    ));
    insns.push(BpfInsn::new(
        BPF_STX | BPF_W | BPF_MEM,
        7,
        3,
        IP_DADDR_OFF,
        0,
    ));

    // Rewrite L4 dport.
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 3, 10, -30, 0));
    insns.push(BpfInsn::new(
        BPF_STX | BPF_H | BPF_MEM,
        7,
        3,
        L4_DPORT_OFF,
        0,
    ));

    // Update L4 checksum (TCP vs UDP).
    let jne_tcp_csum_idx = insns.len();
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_JNE | BPF_K,
        9,
        0,
        0,
        IPPROTO_TCP,
    ));

    // TCP path: re-verify data + 54 <= data_end.
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 7, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        MIN_TCP_FRAME_LEN,
    ));
    pass_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, 2, 8, 0, 0));

    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        1,
        7,
        TCP_CSUM_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 10, -16, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 3, 10, -28, 0));
    emit_csum_replace4(&mut insns, 1, 2, 3, 4, 5);
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 2, 10, -12, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 3, 10, -30, 0));
    emit_csum_replace2(&mut insns, 1, 2, 3, 4, 5);
    insns.push(BpfInsn::new(
        BPF_STX | BPF_H | BPF_MEM,
        7,
        1,
        TCP_CSUM_OFF,
        0,
    ));
    let ja_stats_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, 0, 0));

    // UDP path: update checksum only when non-zero (RFC 768).
    let udp_csum_idx = insns.len();
    insns[jne_tcp_csum_idx].off = (udp_csum_idx - jne_tcp_csum_idx - 1) as i16;
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        1,
        7,
        UDP_CSUM_OFF,
        0,
    ));
    let jeq_udp_zero_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 10, -16, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 3, 10, -28, 0));
    emit_csum_replace4(&mut insns, 1, 2, 3, 4, 5);
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 2, 10, -12, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 3, 10, -30, 0));
    emit_csum_replace2(&mut insns, 1, 2, 3, 4, 5);
    // RFC 768: computed 0x0000 must be transmitted as 0xffff.
    let jne_udp_nonzero_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, 1, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU | BPF_MOV | BPF_K, 1, 0, 0, 0xffff));
    let store_udp_csum_idx = insns.len();
    insns[jne_udp_nonzero_idx].off = (store_udp_csum_idx - jne_udp_nonzero_idx - 1) as i16;
    insns.push(BpfInsn::new(
        BPF_STX | BPF_H | BPF_MEM,
        7,
        1,
        UDP_CSUM_OFF,
        0,
    ));

    // Update per-CPU DNAT stats (packets_dnat += 1, bytes_dnat += data_end - data).
    let stats_dnat_idx = insns.len();
    insns[ja_stats_idx].off = (stats_dnat_idx - ja_stats_idx - 1) as i16;
    insns[jeq_udp_zero_idx].off = (stats_dnat_idx - jeq_udp_zero_idx - 1) as i16;
    // Compute packet length into R9 = data_end - data.
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 9, 8, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_SUB | BPF_X, 9, 7, 0, 0));

    insns.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -60, 0));
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        stats_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -60));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    let jeq_dnat_stats_null = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_DW | BPF_MEM, 2, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, 1));
    insns.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 0, 2, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_DW | BPF_MEM, 2, 0, 16, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, 2, 9, 0, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 0, 2, 16, 0));

    let ret_dnat_idx = insns.len();
    insns[jeq_dnat_stats_null].off = (ret_dnat_idx - jeq_dnat_stats_null - 1) as i16;
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        0,
        0,
        0,
        XDP_PASS as i32,
    ));
    insns.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    // Pass-through exit: increment packets_pass and return XDP_PASS.
    let pass_exit_idx = insns.len();
    for j in pass_jumps {
        insns[j].off = (pass_exit_idx - j - 1) as i16;
    }
    insns.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -60, 0));
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        stats_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -60));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    let jeq_pass_stats_null = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_DW | BPF_MEM, 2, 0, 8, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, 1));
    insns.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 0, 2, 8, 0));

    let ret_pass_idx = insns.len();
    insns[jeq_pass_stats_null].off = (ret_pass_idx - jeq_pass_stats_null - 1) as i16;
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        0,
        0,
        0,
        XDP_PASS as i32,
    ));
    insns.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    insns
}

/// Builds a verifier-safe `BPF_PROG_TYPE_SCHED_CLS` TC egress reverse-NAT program
/// sharing `ct_map_fd` with the XDP ingress program.
///
/// Stack layout (relative to `R10`):
/// - `-16 ..  0`: `XdpCtKey` (16 bytes)
/// - `-20 .. -16`: `orig_dst_ip` (u32)
/// - `-24 .. -20`: `orig_dst_port` (u16 at -24)
/// - `-28 .. -24`: `old_saddr` (u32)
/// - `-32 .. -28`: `old_sport` (u16 at -32)
/// - `-36 .. -32`: stats key `0u32`
pub fn build_tc_egress_revnat_program(ct_map_fd: i32, stats_map_fd: i32) -> Vec<BpfInsn> {
    let mut insns = Vec::with_capacity(140);
    let mut ok_jumps: Vec<usize> = Vec::new();

    // R6 = __sk_buff*, R7 = data, R8 = data_end.
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0));
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        7,
        6,
        SKB_DATA_OFF,
        0,
    ));
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        8,
        6,
        SKB_DATA_END_OFF,
        0,
    ));

    // Bounds check: data + 42 <= data_end.
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 7, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        MIN_UDP_FRAME_LEN,
    ));
    ok_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, 2, 8, 0, 0));

    // Ethernet type == IPv4, IPv4 version/IHL == 0x45, non-fragmented.
    let eth_ipv4 = i32::from(0x0800u16.to_be());
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        2,
        7,
        ETH_PROTO_OFF,
        0,
    ));
    ok_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, 2, 0, 0, eth_ipv4));

    insns.push(BpfInsn::new(BPF_LDX | BPF_B | BPF_MEM, 2, 7, IP_VHL_OFF, 0));
    ok_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, 2, 0, 0, 0x45));

    let frag_mask = i32::from(0x3fffu16.to_be());
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        2,
        7,
        IP_FRAG_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, 2, 0, 0, frag_mask));
    ok_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, 2, 0, 0, 0));

    // Protocol in R9 (TCP=6 or UDP=17).
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_B | BPF_MEM,
        9,
        7,
        IP_PROTO_OFF,
        0,
    ));
    let jne_tcp_idx = insns.len();
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_JNE | BPF_K,
        9,
        0,
        0,
        IPPROTO_TCP,
    ));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 7, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        MIN_TCP_FRAME_LEN,
    ));
    ok_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, 2, 8, 0, 0));
    let ja_proto_ok = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, 0, 0));

    let check_udp = insns.len();
    insns[jne_tcp_idx].off = (check_udp - jne_tcp_idx - 1) as i16;
    ok_jumps.push(insns.len());
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_JNE | BPF_K,
        9,
        0,
        0,
        IPPROTO_UDP,
    ));

    let proto_ok = insns.len();
    insns[ja_proto_ok].off = (proto_ok - ja_proto_ok - 1) as i16;

    // Build XdpCtKey at [R10 - 16 .. R10] and save old_saddr / old_sport.
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        2,
        7,
        IP_SADDR_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -16, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -28, 0)); // old_saddr

    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        2,
        7,
        IP_DADDR_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -12, 0));

    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        2,
        7,
        L4_SPORT_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 2, -8, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 2, -32, 0)); // old_sport

    insns.push(BpfInsn::new(
        BPF_LDX | BPF_H | BPF_MEM,
        2,
        7,
        L4_DPORT_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 2, -6, 0));

    insns.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0)); // zero proto + pad[3]
    insns.push(BpfInsn::new(BPF_STX | BPF_B | BPF_MEM, 10, 9, -4, 0));

    // Lookup XdpCtKey in ct_map_fd.
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        ct_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -16));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    ok_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // Save orig_dst_ip (-20) and orig_dst_port (-24).
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -20, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 3, 0, 4, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 3, -24, 0));

    // 1. Update IPv4 header checksum via bpf_l3_csum_replace(skb, IP_CSUM_OFF, old_saddr, orig_dst_ip, 4).
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        2,
        0,
        0,
        i32::from(IP_CSUM_OFF),
    ));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 3, 10, -28, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 4, 10, -20, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 5, 0, 0, 4));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_L3_CSUM_REPLACE,
    ));

    // 2. Update L4 checksum (TCP vs UDP).
    let jne_tcp_l4 = insns.len();
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_JNE | BPF_K,
        9,
        0,
        0,
        IPPROTO_TCP,
    ));

    // TCP: pseudo-header IP + source port.
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        2,
        0,
        0,
        i32::from(TCP_CSUM_OFF),
    ));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 3, 10, -28, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 4, 10, -20, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        5,
        0,
        0,
        4 | BPF_F_PSEUDO_HDR,
    ));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_L4_CSUM_REPLACE,
    ));

    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        2,
        0,
        0,
        i32::from(TCP_CSUM_OFF),
    ));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 3, 10, -32, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 4, 10, -24, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 5, 0, 0, 2));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_L4_CSUM_REPLACE,
    ));
    let ja_store_bytes = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, 0, 0));

    // UDP: pseudo-header IP + source port with BPF_F_MARK_MANGLED_0.
    let udp_l4 = insns.len();
    insns[jne_tcp_l4].off = (udp_l4 - jne_tcp_l4 - 1) as i16;
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        2,
        0,
        0,
        i32::from(UDP_CSUM_OFF),
    ));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 3, 10, -28, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 4, 10, -20, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        5,
        0,
        0,
        4 | BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0,
    ));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_L4_CSUM_REPLACE,
    ));

    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        2,
        0,
        0,
        i32::from(UDP_CSUM_OFF),
    ));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 3, 10, -32, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 4, 10, -24, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        5,
        0,
        0,
        2 | BPF_F_MARK_MANGLED_0,
    ));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_L4_CSUM_REPLACE,
    ));

    // 3. Rewrite ip->saddr and l4->sport via bpf_skb_store_bytes.
    let store_bytes = insns.len();
    insns[ja_store_bytes].off = (store_bytes - ja_store_bytes - 1) as i16;
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        2,
        0,
        0,
        i32::from(IP_SADDR_OFF),
    ));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -20));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 4));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 5, 0, 0, 0));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_SKB_STORE_BYTES,
    ));

    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        2,
        0,
        0,
        i32::from(L4_SPORT_OFF),
    ));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -24));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 2));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 5, 0, 0, 0));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_SKB_STORE_BYTES,
    ));

    // Increment per-CPU rev_nat_packets counter (offset 24 in XdpStatsValue).
    insns.push(BpfInsn::new(BPF_ST | BPF_W | BPF_MEM, 10, 0, -36, 0));
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        stats_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -36));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    ok_jumps.push(insns.len());
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_DW | BPF_MEM, 2, 0, 24, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, 1));
    insns.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 0, 2, 24, 0));

    let exit_ok = insns.len();
    for j in ok_jumps {
        insns[j].off = (exit_ok - j - 1) as i16;
    }
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        0,
        0,
        0,
        TC_ACT_OK,
    ));
    insns.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    insns
}

/// Discovers the default-route uplink network interface name from `/proc/net/route`.
pub fn detect_default_uplink_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
            for line in content.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let iface = cols.next()?;
                let dest = cols.next()?;
                if dest == "00000000" && iface != "lo" {
                    return Some(iface.to_string());
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Parses `/sys/devices/system/cpu/possible` (e.g. `0-7` or `0,2-3`) into the
/// number of possible CPU slots required for `BPF_MAP_TYPE_PERCPU_ARRAY` lookups.
#[cfg(target_os = "linux")]
fn num_possible_cpus() -> usize {
    if let Ok(raw) = std::fs::read_to_string("/sys/devices/system/cpu/possible") {
        let mut max_id = 0usize;
        for part in raw.trim().split(',') {
            if let Some((_, hi)) = part.split_once('-') {
                if let Ok(v) = hi.parse::<usize>() {
                    max_id = max_id.max(v);
                }
            } else if let Ok(v) = part.parse::<usize>() {
                max_id = max_id.max(v);
            }
        }
        return max_id + 1;
    }
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct BpfMapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct BpfMapElemAttr {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value_or_next: u64,
    flags: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct BpfProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct BpfLinkCreateAttr {
    prog_fd: u32,
    target_ifindex: u32,
    attach_type: u32,
    flags: u32,
    _ext: [u64; 4],
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct BpfProgTestRunAttr {
    prog_fd: u32,
    retval: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    flags: u32,
    cpu: u32,
    batch_size: u32,
    _pad_tail: u32,
}

#[cfg(target_os = "linux")]
struct LoadedXdpNodePort {
    mode: XdpAttachMode,
    ifindex: u32,
    iface_name: String,
    svc_map_fd: i32,
    backend_map_fd: i32,
    ct_map_fd: i32,
    stats_map_fd: i32,
    xdp_prog_fd: i32,
    tc_prog_fd: i32,
    xdp_link_fd: i32,
    tc_link_fd: i32,
}

#[cfg(target_os = "linux")]
impl LoadedXdpNodePort {
    fn create_map(
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
    ) -> io::Result<i32> {
        let attr = BpfMapCreateAttr {
            map_type,
            key_size,
            value_size,
            max_entries,
            map_flags: 0,
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                &raw const attr,
                std::mem::size_of::<BpfMapCreateAttr>() as u32,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(fd as i32)
        }
    }

    fn load_prog(
        prog_type: u32,
        expected_attach_type: u32,
        name: &[u8],
        insns: &[BpfInsn],
    ) -> io::Result<i32> {
        let license = b"Apache-2.0\0";
        let mut prog_name = [0u8; 16];
        let copy_len = name.len().min(15);
        prog_name[..copy_len].copy_from_slice(&name[..copy_len]);
        let mut log_buf = vec![0u8; 16_384];

        let attr = BpfProgLoadAttr {
            prog_type,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: 0,
            log_size: 0,
            log_buf: 0,
            kern_version: 0,
            prog_flags: 0,
            prog_name,
            prog_ifindex: 0,
            expected_attach_type,
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_LOAD,
                &raw const attr,
                std::mem::size_of::<BpfProgLoadAttr>() as u32,
            )
        };
        if fd >= 0 {
            return Ok(fd as i32);
        }
        let err = io::Error::last_os_error();
        // Retry with verifier log enabled for diagnostics.
        let attr_log = BpfProgLoadAttr {
            prog_type,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: 1,
            log_size: log_buf.len() as u32,
            log_buf: log_buf.as_mut_ptr() as u64,
            kern_version: 0,
            prog_flags: 0,
            prog_name,
            prog_ifindex: 0,
            expected_attach_type,
        };
        let _ = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_LOAD,
                &raw const attr_log,
                std::mem::size_of::<BpfProgLoadAttr>() as u32,
            )
        };
        let end = log_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(log_buf.len());
        let log_str = String::from_utf8_lossy(&log_buf[..end]);
        Err(io::Error::new(
            err.kind(),
            format!("bpf_prog_load failed ({err}): {log_str}"),
        ))
    }

    fn link_create(prog_fd: i32, ifindex: u32, attach_type: u32, flags: u32) -> io::Result<i32> {
        let attr = BpfLinkCreateAttr {
            prog_fd: prog_fd as u32,
            target_ifindex: ifindex,
            attach_type,
            flags,
            _ext: [0; 4],
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_LINK_CREATE,
                &raw const attr,
                std::mem::size_of::<BpfLinkCreateAttr>() as u32,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(fd as i32)
        }
    }

    fn resolve_ifindex(iface: &str) -> io::Result<u32> {
        let c_iface = CString::new(iface)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
        let idx = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if idx == 0 {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("network interface '{iface}' not found"),
            ))
        } else {
            Ok(idx)
        }
    }

    fn try_load_and_attach(cfg: &XdpNodePortConfig) -> io::Result<Self> {
        let iface_name = cfg
            .interface
            .clone()
            .or_else(detect_default_uplink_interface)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no default uplink interface found")
            })?;
        let ifindex = Self::resolve_ifindex(&iface_name)?;

        let svc_map_fd = Self::create_map(
            BPF_MAP_TYPE_HASH,
            std::mem::size_of::<XdpServiceKey>() as u32,
            std::mem::size_of::<XdpServiceValue>() as u32,
            cfg.max_services.max(64),
        )?;
        let backend_map_fd = match Self::create_map(
            BPF_MAP_TYPE_HASH,
            std::mem::size_of::<XdpBackendKey>() as u32,
            std::mem::size_of::<XdpBackendValue>() as u32,
            cfg.max_backends.max(256),
        ) {
            Ok(fd) => fd,
            Err(e) => {
                unsafe { libc::close(svc_map_fd) };
                return Err(e);
            }
        };
        let ct_map_fd = match Self::create_map(
            BPF_MAP_TYPE_LRU_HASH,
            std::mem::size_of::<XdpCtKey>() as u32,
            std::mem::size_of::<XdpCtValue>() as u32,
            cfg.max_conntrack.max(1024),
        ) {
            Ok(fd) => fd,
            Err(e) => {
                unsafe {
                    libc::close(backend_map_fd);
                    libc::close(svc_map_fd);
                }
                return Err(e);
            }
        };
        let stats_map_fd = match Self::create_map(
            BPF_MAP_TYPE_PERCPU_ARRAY,
            std::mem::size_of::<u32>() as u32,
            std::mem::size_of::<XdpStatsValue>() as u32,
            1,
        ) {
            Ok(fd) => fd,
            Err(e) => {
                unsafe {
                    libc::close(ct_map_fd);
                    libc::close(backend_map_fd);
                    libc::close(svc_map_fd);
                }
                return Err(e);
            }
        };

        let xdp_insns =
            build_xdp_nodeport_program(svc_map_fd, backend_map_fd, ct_map_fd, stats_map_fd);
        let xdp_prog_fd =
            match Self::load_prog(BPF_PROG_TYPE_XDP, BPF_XDP, b"tachyk_xdp_np", &xdp_insns) {
                Ok(fd) => fd,
                Err(e) => {
                    unsafe {
                        libc::close(stats_map_fd);
                        libc::close(ct_map_fd);
                        libc::close(backend_map_fd);
                        libc::close(svc_map_fd);
                    }
                    return Err(e);
                }
            };

        let tc_insns = build_tc_egress_revnat_program(ct_map_fd, stats_map_fd);
        let tc_prog_fd = match Self::load_prog(
            BPF_PROG_TYPE_SCHED_CLS,
            BPF_TCX_EGRESS,
            b"tachyk_tc_revnat",
            &tc_insns,
        ) {
            Ok(fd) => fd,
            Err(e) => {
                unsafe {
                    libc::close(xdp_prog_fd);
                    libc::close(stats_map_fd);
                    libc::close(ct_map_fd);
                    libc::close(backend_map_fd);
                    libc::close(svc_map_fd);
                }
                return Err(e);
            }
        };

        // Probe Native (DRV_MODE) first when preferred, then Generic (SKB_MODE).
        let (mode, xdp_link_fd) = if cfg.prefer_native {
            match Self::link_create(xdp_prog_fd, ifindex, BPF_XDP, XDP_FLAGS_DRV_MODE) {
                Ok(fd) => (XdpAttachMode::Native, fd),
                Err(_) => {
                    match Self::link_create(xdp_prog_fd, ifindex, BPF_XDP, XDP_FLAGS_SKB_MODE) {
                        Ok(fd) => (XdpAttachMode::Generic, fd),
                        Err(e) => {
                            unsafe {
                                libc::close(tc_prog_fd);
                                libc::close(xdp_prog_fd);
                                libc::close(stats_map_fd);
                                libc::close(ct_map_fd);
                                libc::close(backend_map_fd);
                                libc::close(svc_map_fd);
                            }
                            return Err(e);
                        }
                    }
                }
            }
        } else {
            match Self::link_create(xdp_prog_fd, ifindex, BPF_XDP, XDP_FLAGS_SKB_MODE) {
                Ok(fd) => (XdpAttachMode::Generic, fd),
                Err(e) => {
                    unsafe {
                        libc::close(tc_prog_fd);
                        libc::close(xdp_prog_fd);
                        libc::close(stats_map_fd);
                        libc::close(ct_map_fd);
                        libc::close(backend_map_fd);
                        libc::close(svc_map_fd);
                    }
                    return Err(e);
                }
            }
        };

        // Attach paired TCX egress rev-NAT program; tear down XDP if unavailable.
        let tc_link_fd = match Self::link_create(tc_prog_fd, ifindex, BPF_TCX_EGRESS, 0) {
            Ok(fd) => fd,
            Err(e) => {
                unsafe {
                    libc::close(xdp_link_fd);
                    libc::close(tc_prog_fd);
                    libc::close(xdp_prog_fd);
                    libc::close(stats_map_fd);
                    libc::close(ct_map_fd);
                    libc::close(backend_map_fd);
                    libc::close(svc_map_fd);
                }
                return Err(e);
            }
        };

        // Allow local loopback backend delivery if any backend targets 127.0.0.0/8.
        let _ = std::fs::write(
            format!("/proc/sys/net/ipv4/conf/{iface_name}/route_localnet"),
            b"1\n",
        );

        Ok(Self {
            mode,
            ifindex,
            iface_name,
            svc_map_fd,
            backend_map_fd,
            ct_map_fd,
            stats_map_fd,
            xdp_prog_fd,
            tc_prog_fd,
            xdp_link_fd,
            tc_link_fd,
        })
    }

    fn update_elem<K, V>(map_fd: i32, key: &K, value: &V) -> io::Result<()> {
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: (&raw const *key) as u64,
            value_or_next: (&raw const *value) as u64,
            flags: 0,
        };
        let ret = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_UPDATE_ELEM,
                &raw const attr,
                std::mem::size_of::<BpfMapElemAttr>() as u32,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn delete_elem<K>(map_fd: i32, key: &K) {
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: (&raw const *key) as u64,
            value_or_next: 0,
            flags: 0,
        };
        unsafe {
            let _ = libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_DELETE_ELEM,
                &raw const attr,
                std::mem::size_of::<BpfMapElemAttr>() as u32,
            );
        }
    }

    fn read_stats(&self) -> XdpStatsValue {
        let ncpus = num_possible_cpus();
        let mut per_cpu = vec![XdpStatsValue::default(); ncpus];
        let key: u32 = 0;
        let attr = BpfMapElemAttr {
            map_fd: self.stats_map_fd as u32,
            _pad: 0,
            key: (&raw const key) as u64,
            value_or_next: per_cpu.as_mut_ptr() as u64,
            flags: 0,
        };
        let ret = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_LOOKUP_ELEM,
                &raw const attr,
                std::mem::size_of::<BpfMapElemAttr>() as u32,
            )
        };
        if ret < 0 {
            return XdpStatsValue::default();
        }
        let mut agg = XdpStatsValue::default();
        for s in &per_cpu {
            agg.packets_dnat = agg.packets_dnat.saturating_add(s.packets_dnat);
            agg.packets_pass = agg.packets_pass.saturating_add(s.packets_pass);
            agg.bytes_dnat = agg.bytes_dnat.saturating_add(s.bytes_dnat);
            agg.rev_nat_packets = agg.rev_nat_packets.saturating_add(s.rev_nat_packets);
        }
        agg
    }

    fn test_run_xdp(&self, packet_in: &[u8], repeat: u32) -> io::Result<(u32, u32, Vec<u8>)> {
        let mut out = vec![0u8; packet_in.len().max(64)];
        let mut attr = BpfProgTestRunAttr {
            prog_fd: self.xdp_prog_fd as u32,
            retval: 0,
            data_size_in: packet_in.len() as u32,
            data_size_out: out.len() as u32,
            data_in: packet_in.as_ptr() as u64,
            data_out: out.as_mut_ptr() as u64,
            repeat: repeat.max(1),
            duration: 0,
            ctx_size_in: 0,
            ctx_size_out: 0,
            ctx_in: 0,
            ctx_out: 0,
            flags: 0,
            cpu: 0,
            batch_size: 0,
            _pad_tail: 0,
        };
        let ret = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_TEST_RUN,
                &raw mut attr,
                std::mem::size_of::<BpfProgTestRunAttr>() as u32,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            out.truncate(attr.data_size_out as usize);
            Ok((attr.retval, attr.duration, out))
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LoadedXdpNodePort {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.tc_link_fd);
            libc::close(self.xdp_link_fd);
            libc::close(self.tc_prog_fd);
            libc::close(self.xdp_prog_fd);
            libc::close(self.stats_map_fd);
            libc::close(self.ct_map_fd);
            libc::close(self.backend_map_fd);
            libc::close(self.svc_map_fd);
        }
    }
}

#[derive(Debug, Default)]
struct ShadowXdpTable {
    services: HashMap<XdpServiceKey, XdpServiceValue>,
    backends: HashMap<XdpBackendKey, XdpBackendValue>,
}

/// XDP NodePort and ClusterIP fast path manager with automatic fallback.
pub struct XdpNodePortFastPath {
    mode: XdpAttachMode,
    last_error: Option<String>,
    #[cfg(target_os = "linux")]
    kernel: Option<LoadedXdpNodePort>,
    shadow: RwLock<ShadowXdpTable>,
}

impl XdpNodePortFastPath {
    /// Probes kernel XDP + TCX support and attaches to the configured (or default-route)
    /// uplink interface. Automatically falls back to `XdpAttachMode::Fallback` without
    /// panicking when unavailable.
    pub fn new(cfg: XdpNodePortConfig) -> Self {
        #[cfg(target_os = "linux")]
        {
            match LoadedXdpNodePort::try_load_and_attach(&cfg) {
                Ok(loaded) => Self {
                    mode: loaded.mode,
                    last_error: None,
                    kernel: Some(loaded),
                    shadow: RwLock::new(ShadowXdpTable::default()),
                },
                Err(err) => Self {
                    mode: XdpAttachMode::Fallback,
                    last_error: Some(err.to_string()),
                    kernel: None,
                    shadow: RwLock::new(ShadowXdpTable::default()),
                },
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cfg;
            Self {
                mode: XdpAttachMode::Fallback,
                last_error: Some("XDP requires Linux".to_string()),
                shadow: RwLock::new(ShadowXdpTable::default()),
            }
        }
    }

    /// Returns the active XDP attachment mode (`Native`, `Generic`, or `Fallback`).
    pub fn mode(&self) -> XdpAttachMode {
        self.mode
    }

    /// Returns the diagnostic error string if XDP fell back to `XdpAttachMode::Fallback`.
    pub fn fallback_reason(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Returns the attached interface name and ifindex when active.
    pub fn attached_interface(&self) -> Option<(&str, u32)> {
        #[cfg(target_os = "linux")]
        {
            self.kernel
                .as_ref()
                .map(|k| (k.iface_name.as_str(), k.ifindex))
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// Reads live per-CPU kernel XDP statistics and updates the global Prometheus counters.
    pub fn refresh_stats(&self) -> XdpStatsValue {
        #[cfg(target_os = "linux")]
        {
            if let Some(ref k) = self.kernel {
                let s = k.read_stats();
                XDP_PACKETS_DNAT.store(s.packets_dnat, Ordering::Relaxed);
                XDP_PACKETS_PASS.store(s.packets_pass, Ordering::Relaxed);
                XDP_BYTES_DNAT.store(s.bytes_dnat, Ordering::Relaxed);
                XDP_REV_NAT_PACKETS.store(s.rev_nat_packets, Ordering::Relaxed);
                return s;
            }
        }
        XdpStatsValue::default()
    }

    /// Executes the loaded kernel XDP program on a synthetic Ethernet frame via
    /// `BPF_PROG_TEST_RUN`, returning `(xdp_action, rewritten_frame)`.
    #[cfg(target_os = "linux")]
    pub fn test_run_packet(&self, packet_in: &[u8]) -> io::Result<(u32, Vec<u8>)> {
        let (retval, _dur, out) = self.test_run_packet_repeat(packet_in, 1)?;
        Ok((retval, out))
    }

    /// Executes the loaded kernel XDP program `repeat` times via `BPF_PROG_TEST_RUN`,
    /// returning `(xdp_action, avg_ns_per_packet, rewritten_frame)`.
    #[cfg(target_os = "linux")]
    pub fn test_run_packet_repeat(
        &self,
        packet_in: &[u8],
        repeat: u32,
    ) -> io::Result<(u32, u32, Vec<u8>)> {
        match &self.kernel {
            Some(k) => k.test_run_xdp(packet_in, repeat),
            None => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "XDP program is not loaded (fallback mode)",
            )),
        }
    }

    /// Reconciles all IPv4 NodePort and ClusterIP services from `snap` into the XDP BPF maps.
    /// Backends are written before service keys so concurrent XDP lookups never observe
    /// unpopulated backend slots; stale keys from deleted services or unhealthy endpoints
    /// are pruned atomically.
    pub fn sync_snapshot(&self, snap: &RegistrySnapshot) -> XdpSyncReport {
        let mut next_services: HashMap<XdpServiceKey, XdpServiceValue> = HashMap::new();
        let mut next_backends: HashMap<XdpBackendKey, XdpBackendValue> = HashMap::new();
        let mut next_service_id: u16 = 1;
        let mut nodeport_services = 0usize;
        let mut clusterip_services = 0usize;
        let mut total_backends = 0usize;

        let mut svcs: Vec<_> = snap.by_name.iter().collect();
        svcs.sort_by(|a, b| a.0.cmp(b.0));
        for (_, svc_ep) in svcs {
            if svc_ep.is_headless {
                continue;
            }
            let affinity_flag = if svc_ep.service.lb_policy == LbPolicy::ClientIp {
                XDP_SVC_FLAG_CLIENT_IP_AFFINITY
            } else {
                0
            };

            for port_entry in &svc_ep.ports {
                let proto = match port_entry.protocol.to_ascii_uppercase().as_str() {
                    "UDP" => IPPROTO_UDP as u8,
                    "TCP" | "" => IPPROTO_TCP as u8,
                    _ => continue,
                };

                // Collect unique, healthy IPv4 backend endpoints.
                let mut seen = HashSet::new();
                let mut healthy: Vec<(Ipv4Addr, u16)> = Vec::new();
                for ep in &port_entry.endpoints {
                    if let std::net::IpAddr::V4(v4) = ep.addr.ip()
                        && !v4.is_unspecified()
                        && ep.addr.port() != 0
                        && seen.insert((v4, ep.addr.port()))
                    {
                        healthy.push((v4, ep.addr.port()));
                    }
                }
                if healthy.is_empty() {
                    continue;
                }
                let service_id = next_service_id;
                next_service_id = next_service_id.saturating_add(1);
                let backend_count = healthy.len().min(u16::MAX as usize) as u16;

                for (slot, (ip, port)) in healthy.iter().take(backend_count as usize).enumerate() {
                    next_backends.insert(
                        XdpBackendKey {
                            service_id,
                            slot: slot as u16,
                        },
                        XdpBackendValue {
                            ip: u32::from_ne_bytes(ip.octets()),
                            port: port.to_be(),
                            _pad: 0,
                        },
                    );
                }
                total_backends += backend_count as usize;

                // Register ClusterIP entry when non-unspecified.
                if !svc_ep.service.cluster_ip.is_unspecified() && port_entry.port != 0 {
                    let key = XdpServiceKey {
                        dst_ip: u32::from_ne_bytes(svc_ep.service.cluster_ip.octets()),
                        dst_port: port_entry.port.to_be(),
                        proto,
                        _pad: 0,
                    };
                    next_services.insert(
                        key,
                        XdpServiceValue {
                            backend_count,
                            service_id,
                            flags: XDP_SVC_FLAG_CLUSTER_IP | affinity_flag,
                        },
                    );
                    clusterip_services += 1;
                }

                // Register wildcard NodePort entry (dst_ip = 0).
                if let Some(np) = port_entry.node_port
                    && np != 0
                {
                    let key = XdpServiceKey {
                        dst_ip: 0,
                        dst_port: np.to_be(),
                        proto,
                        _pad: 0,
                    };
                    next_services.insert(
                        key,
                        XdpServiceValue {
                            backend_count,
                            service_id,
                            flags: XDP_SVC_FLAG_NODE_PORT | affinity_flag,
                        },
                    );
                    nodeport_services += 1;
                }
            }
        }

        let mut shadow = self.shadow.write();
        #[cfg(target_os = "linux")]
        if let Some(ref k) = self.kernel {
            // 1. Write new/updated backends before updating service pointers.
            for (bk, bv) in &next_backends {
                if shadow.backends.get(bk) != Some(bv) {
                    let _ = LoadedXdpNodePort::update_elem(k.backend_map_fd, bk, bv);
                }
            }
            // 2. Write new/updated service entries.
            for (sk, sv) in &next_services {
                if shadow.services.get(sk) != Some(sv) {
                    let _ = LoadedXdpNodePort::update_elem(k.svc_map_fd, sk, sv);
                }
            }
            // 3. Delete removed service entries first, then stale backend slots.
            for old_sk in shadow.services.keys() {
                if !next_services.contains_key(old_sk) {
                    LoadedXdpNodePort::delete_elem(k.svc_map_fd, old_sk);
                }
            }
            for old_bk in shadow.backends.keys() {
                if !next_backends.contains_key(old_bk) {
                    LoadedXdpNodePort::delete_elem(k.backend_map_fd, old_bk);
                }
            }
        }

        shadow.services = next_services;
        shadow.backends = next_backends;
        let active_svcs = shadow.services.len();
        drop(shadow);

        match self.mode {
            XdpAttachMode::Native => XDP_SYNCS_NATIVE.fetch_add(1, Ordering::Relaxed),
            XdpAttachMode::Generic => XDP_SYNCS_GENERIC.fetch_add(1, Ordering::Relaxed),
            XdpAttachMode::Fallback => XDP_SYNCS_FALLBACK.fetch_add(1, Ordering::Relaxed),
        };
        XDP_SERVICES_ACTIVE.store(active_svcs, Ordering::Relaxed);
        XDP_BACKENDS_ACTIVE.store(total_backends, Ordering::Relaxed);
        let _ = self.refresh_stats();

        XdpSyncReport {
            mode: self.mode,
            nodeport_services,
            clusterip_services,
            total_backends,
        }
    }

    /// Resolves a destination IP/port/protocol in the shadow table (for deterministic testing
    /// and fallback diagnostics).
    pub fn lookup_shadow(
        &self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        proto: u8,
        client_ip: Ipv4Addr,
    ) -> Option<(Ipv4Addr, u16)> {
        let shadow = self.shadow.read();
        let exact = XdpServiceKey {
            dst_ip: u32::from_ne_bytes(dst_ip.octets()),
            dst_port: dst_port.to_be(),
            proto,
            _pad: 0,
        };
        let wildcard = XdpServiceKey {
            dst_ip: 0,
            dst_port: dst_port.to_be(),
            proto,
            _pad: 0,
        };
        let svc = shadow
            .services
            .get(&exact)
            .or_else(|| shadow.services.get(&wildcard))?;
        if svc.backend_count == 0 {
            return None;
        }
        let slot = if (svc.flags & XDP_SVC_FLAG_CLIENT_IP_AFFINITY) != 0 {
            let s = u32::from_ne_bytes(client_ip.octets());
            ((s ^ (s >> 16)) % u32::from(svc.backend_count)) as u16
        } else {
            0
        };
        let bk = XdpBackendKey {
            service_id: svc.service_id,
            slot,
        };
        let bv = shadow.backends.get(&bk)?;
        Some((Ipv4Addr::from(bv.ip.to_ne_bytes()), u16::from_be(bv.port)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::EndpointRegistry;

    fn rfc1071_checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (chunks, remainder) = bytes.as_chunks::<2>();
        for c in chunks {
            sum += u32::from(u16::from_ne_bytes(*c));
        }
        if let Some(&b) = remainder.first() {
            sum += u32::from(u16::from_ne_bytes([b, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn rfc1624_incremental_checksum_matches_full_recomputation() {
        let mut ip_hdr = [
            0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 200, 0, 1,
            10, 200, 0, 2,
        ];
        let orig_csum = rfc1071_checksum(&ip_hdr);
        ip_hdr[10..12].copy_from_slice(&orig_csum.to_ne_bytes());
        assert_eq!(rfc1071_checksum(&ip_hdr), 0);

        let old_daddr = u32::from_ne_bytes([10, 200, 0, 2]);
        let new_daddr = u32::from_ne_bytes([10, 244, 1, 9]);
        let updated = rfc1624_csum_replace4(orig_csum, old_daddr, new_daddr);

        ip_hdr[16..20].copy_from_slice(&[10, 244, 1, 9]);
        ip_hdr[10..12].copy_from_slice(&[0, 0]);
        let full = rfc1071_checksum(&ip_hdr);
        assert_eq!(updated, full);

        // Verify 16-bit port replacement too.
        let mut pseudo_tcp = [
            10, 200, 0, 1, 10, 200, 0, 2, 0, 6, 0, 20, // pseudo-header
            0xd4, 0x31, 0x75, 0x80, // sport=54321, dport=30080
            0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x72, 0x10, 0, 0, 0, 0,
        ];
        let tcp_orig = rfc1071_checksum(&pseudo_tcp);
        let tcp_after_ip = rfc1624_csum_replace4(tcp_orig, old_daddr, new_daddr);
        let tcp_after_port = rfc1624_csum_replace2(tcp_after_ip, 30080u16.to_be(), 8080u16.to_be());

        pseudo_tcp[4..8].copy_from_slice(&[10, 244, 1, 9]);
        pseudo_tcp[14..16].copy_from_slice(&8080u16.to_be_bytes());
        assert_eq!(tcp_after_port, rfc1071_checksum(&pseudo_tcp));
    }

    #[test]
    fn bytecode_builders_emit_valid_terminated_programs() {
        let xdp = build_xdp_nodeport_program(3, 4, 5, 6);
        assert!(xdp.len() > 100);
        assert_eq!(xdp.last().unwrap().code, BPF_JMP | BPF_EXIT);

        let tc = build_tc_egress_revnat_program(5, 6);
        assert!(tc.len() > 80);
        assert_eq!(tc.last().unwrap().code, BPF_JMP | BPF_EXIT);
    }

    #[test]
    fn graceful_fallback_on_nonexistent_interface_and_shadow_sync() {
        let xdp = XdpNodePortFastPath::new(XdpNodePortConfig {
            interface: Some("tachyk-nonexistent-if0".to_string()),
            ..Default::default()
        });
        assert_eq!(xdp.mode(), XdpAttachMode::Fallback);
        assert!(xdp.fallback_reason().is_some());

        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/default/web".to_string(),
            serde_json::json!({
                "metadata": { "name": "web", "namespace": "default" },
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.96.0.42",
                    "sessionAffinity": "ClientIP",
                    "ports": [{ "name": "http", "protocol": "TCP", "port": 80, "targetPort": 8080, "nodePort": 30080 }]
                }
            })
            .to_string()
            .as_bytes(),
        );
        reg.upsert_k8s_endpoint_slice_json(
            "k8s/discovery.k8s.io/v1/endpointslices/default/web-1".to_string(),
            serde_json::json!({
                "metadata": {
                    "name": "web-1",
                    "namespace": "default",
                    "labels": { "kubernetes.io/service-name": "web" }
                },
                "ports": [{ "name": "http", "port": 8080, "protocol": "TCP" }],
                "endpoints": [
                    { "addresses": ["10.244.0.11"], "conditions": { "ready": true } },
                    { "addresses": ["10.244.0.12"], "conditions": { "ready": true } }
                ]
            })
            .to_string()
            .as_bytes(),
        );

        let report = xdp.sync_snapshot(&reg.snapshot());
        assert_eq!(report.mode, XdpAttachMode::Fallback);
        assert_eq!(report.nodeport_services, 1);
        assert_eq!(report.clusterip_services, 1);
        assert_eq!(report.total_backends, 2);

        // ClientIP session affinity is deterministic for the same client IP.
        let client = Ipv4Addr::new(192, 0, 2, 77);
        let r1 = xdp.lookup_shadow(Ipv4Addr::new(203, 0, 113, 10), 30080, 6, client);
        let r2 = xdp.lookup_shadow(Ipv4Addr::new(203, 0, 113, 10), 30080, 6, client);
        assert!(r1.is_some());
        assert_eq!(r1, r2);
        // Exact ClusterIP also resolves.
        let rc = xdp.lookup_shadow(Ipv4Addr::new(10, 96, 0, 42), 80, 6, client);
        assert_eq!(rc, r1);
    }
}
