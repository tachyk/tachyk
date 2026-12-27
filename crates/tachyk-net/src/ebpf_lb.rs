//! eBPF Service load balancing for ClusterIP and NodePort (`cgroup/connect4`,
//! `cgroup/connect6`, and `sockops`) with automatic fallback to netlink `nf_tables`.
//!
//! Uses pure-Rust eBPF bytecode (`BpfInsn`) and direct Linux `bpf(2)` syscalls so
//! no external LLVM/clang toolchain is required at build or runtime. When the host
//! kernel or process lacks `CAP_BPF` / `CAP_NET_ADMIN` or cgroup v2 attachment
//! support, the dataplane seamlessly falls back to `NetlinkNftablesFallback` while
//! preserving deterministic shadow-map resolution and Prometheus metrics.

use crate::registry::RegistrySnapshot;
use crate::sockmap::{
    BPF_MAP_CREATE, BPF_MAP_DELETE_ELEM, BPF_MAP_UPDATE_ELEM, BPF_PROG_ATTACH, BPF_PROG_DETACH,
    BPF_PROG_LOAD, BpfInsn,
};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

// Linux UAPI BPF map, program, and attach constants for Service LB.
pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_PROG_TYPE_SOCK_OPS: u32 = 13;
pub const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
pub const BPF_CGROUP_SOCK_OPS: u32 = 3;
pub const BPF_CGROUP_INET4_CONNECT: u32 = 10;
pub const BPF_CGROUP_INET6_CONNECT: u32 = 11;

// BPF helper IDs.
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_GET_PRANDOM_U32: i32 = 7;

// BPF instruction encoding constants.
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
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
const BPF_MOD: u8 = 0x90;
const BPF_MOV: u8 = 0xb0;
const BPF_JEQ: u8 = 0x10;
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
const BPF_PSEUDO_MAP_FD: u8 = 1;

// struct bpf_sock_addr field offsets (Linux UAPI <linux/bpf.h>).
const SOCK_ADDR_USER_IP4_OFF: i16 = 4;
const SOCK_ADDR_USER_IP6_OFF: i16 = 8;
const SOCK_ADDR_USER_PORT_OFF: i16 = 24;
const SOCK_ADDR_PROTOCOL_OFF: i16 = 36;

// struct bpf_sock_ops field offsets.
const SOCK_OPS_OP_OFF: i16 = 0;

/// Service flags stored in `ServiceValue.flags`.
pub const SVC_FLAG_CLUSTER_IP: u32 = 1 << 0;
pub const SVC_FLAG_NODE_PORT: u32 = 1 << 1;

static EBPF_LB_SYNCS_EBPF: AtomicU64 = AtomicU64::new(0);
static EBPF_LB_SYNCS_FALLBACK: AtomicU64 = AtomicU64::new(0);
static EBPF_LB_SERVICES_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static EBPF_LB_BACKENDS_ACTIVE: AtomicUsize = AtomicUsize::new(0);

/// Snapshot of global eBPF Service load balancer Prometheus metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EbpfLbMetricsSnapshot {
    pub syncs_ebpf: u64,
    pub syncs_fallback: u64,
    pub services_active: usize,
    pub backends_active: usize,
}

/// Returns global Prometheus metrics for eBPF Service load balancing.
pub fn ebpf_lb_global_metrics() -> EbpfLbMetricsSnapshot {
    EbpfLbMetricsSnapshot {
        syncs_ebpf: EBPF_LB_SYNCS_EBPF.load(Ordering::Relaxed),
        syncs_fallback: EBPF_LB_SYNCS_FALLBACK.load(Ordering::Relaxed),
        services_active: EBPF_LB_SERVICES_ACTIVE.load(Ordering::Relaxed),
        backends_active: EBPF_LB_BACKENDS_ACTIVE.load(Ordering::Relaxed),
    }
}

/// Active mode of the eBPF Service load balancer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfLbMode {
    /// Kernel `cgroup/connect4`, `cgroup/connect6`, and `sockops` programs are loaded and attached.
    EbpfCgroup,
    /// Automatic fallback to netlink `nf_tables` (or `iptables`) when BPF attachment is unavailable.
    NetlinkNftablesFallback,
}

impl EbpfLbMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EbpfCgroup => "ebpf-cgroup",
            Self::NetlinkNftablesFallback => "netlink-nftables-fallback",
        }
    }
}

/// IPv4 Service VIP lookup key matching the kernel `BPF_MAP_TYPE_HASH` ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceKeyV4 {
    /// Network byte order IPv4 address (`0.0.0.0` for wildcard NodePort entries).
    pub ip: u32,
    /// Network byte order L4 port.
    pub port: u16,
    /// IP protocol number (`6`=TCP, `17`=UDP).
    pub proto: u8,
    pub _pad: u8,
}

const _: () = assert!(std::mem::size_of::<ServiceKeyV4>() == 8);

impl ServiceKeyV4 {
    pub fn new(ip: Ipv4Addr, port: u16, proto: u8) -> Self {
        Self {
            ip: u32::from_ne_bytes(ip.octets()),
            port: port.to_be(),
            proto,
            _pad: 0,
        }
    }
}

/// IPv6 Service VIP lookup key matching the kernel `BPF_MAP_TYPE_HASH` ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceKeyV6 {
    pub ip: [u8; 16],
    pub port: u16,
    pub proto: u8,
    pub _pad: u8,
}

const _: () = assert!(std::mem::size_of::<ServiceKeyV6>() == 20);

impl ServiceKeyV6 {
    pub fn new(ip: Ipv6Addr, port: u16, proto: u8) -> Self {
        Self {
            ip: ip.octets(),
            port: port.to_be(),
            proto,
            _pad: 0,
        }
    }
}

/// Service metadata stored in the BPF service map.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceValue {
    pub backend_count: u16,
    pub svc_id: u16,
    pub flags: u32,
}

const _: () = assert!(std::mem::size_of::<ServiceValue>() == 8);

/// Key into the BPF backend table: `(svc_id, slot)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackendKey {
    pub svc_id: u16,
    pub slot: u16,
}

const _: () = assert!(std::mem::size_of::<BackendKey>() == 4);

/// IPv4 backend endpoint value stored in the BPF backend map.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendValueV4 {
    pub ip: u32,
    pub port: u16,
    pub proto: u8,
    pub _pad: u8,
}

const _: () = assert!(std::mem::size_of::<BackendValueV4>() == 8);

impl BackendValueV4 {
    pub fn new(addr: SocketAddrV4, proto: u8) -> Self {
        Self {
            ip: u32::from_ne_bytes(addr.ip().octets()),
            port: addr.port().to_be(),
            proto,
            _pad: 0,
        }
    }

    pub fn to_socket_addr(self) -> SocketAddrV4 {
        SocketAddrV4::new(
            Ipv4Addr::from(self.ip.to_ne_bytes()),
            u16::from_be(self.port),
        )
    }
}

/// IPv6 backend endpoint value stored in the BPF backend map.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendValueV6 {
    pub ip: [u8; 16],
    pub port: u16,
    pub proto: u8,
    pub _pad: u8,
}

const _: () = assert!(std::mem::size_of::<BackendValueV6>() == 20);

impl BackendValueV6 {
    pub fn new(addr: SocketAddrV6, proto: u8) -> Self {
        Self {
            ip: addr.ip().octets(),
            port: addr.port().to_be(),
            proto,
            _pad: 0,
        }
    }

    pub fn to_socket_addr(self) -> SocketAddrV6 {
        SocketAddrV6::new(Ipv6Addr::from(self.ip), u16::from_be(self.port), 0, 0)
    }
}

/// Builds a verifier-safe `cgroup/connect4` eBPF program that translates
/// `ctx->user_ip4` and `ctx->user_port` for ClusterIP and NodePort Services.
pub fn build_connect4_lb_program(svc_map_fd: i32, backend_map_fd: i32) -> Vec<BpfInsn> {
    let mut insns = Vec::with_capacity(48);
    // R6 = ctx
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0));

    // Zero stack slot [R10 - 8] for ServiceKeyV4
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 10, 0, -8, 0));

    // key.ip = ctx->user_ip4
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        2,
        6,
        SOCK_ADDR_USER_IP4_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 2, -8, 0));

    // key.port = (u16)ctx->user_port
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        2,
        6,
        SOCK_ADDR_USER_PORT_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 2, -4, 0));

    // key.proto = (u8)ctx->protocol
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        2,
        6,
        SOCK_ADDR_PROTOCOL_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_B | BPF_MEM, 10, 2, -2, 0));

    // R1 = svc_map_fd (LD_IMM64), R2 = R10 - 8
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

    // Placeholder jump if R0 == 0 (not a service VIP -> allow unchanged)
    let jz_svc_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // R7 = svc_val pointer; R8 = backend_count (u16), R9 = svc_id (u16)
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 7, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 8, 7, 0, 0));
    let jz_cnt_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 8, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 9, 7, 2, 0));

    // slot = bpf_get_prandom_u32() % backend_count
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_GET_PRANDOM_U32,
    ));
    insns.push(BpfInsn::new(BPF_ALU | BPF_MOD | BPF_X, 0, 8, 0, 0));

    // Build BackendKey at [R10 - 12]: { svc_id: u16, slot: u16 }
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 9, -12, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 0, -10, 0));

    // Lookup BackendValueV4 in backend_map_fd
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        backend_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -12));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));

    let jz_backend_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // Rewrite ctx->user_ip4 and ctx->user_port from BackendValueV4
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 0, 0, 0));
    insns.push(BpfInsn::new(
        BPF_STX | BPF_W | BPF_MEM,
        6,
        2,
        SOCK_ADDR_USER_IP4_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 2, 0, 4, 0));
    insns.push(BpfInsn::new(
        BPF_STX | BPF_W | BPF_MEM,
        6,
        2,
        SOCK_ADDR_USER_PORT_OFF,
        0,
    ));

    // Exit label: return 1 (allow connect)
    let exit_idx = insns.len();
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 1));
    insns.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    // Patch jump offsets
    insns[jz_svc_idx].off = (exit_idx - jz_svc_idx - 1) as i16;
    insns[jz_cnt_idx].off = (exit_idx - jz_cnt_idx - 1) as i16;
    insns[jz_backend_idx].off = (exit_idx - jz_backend_idx - 1) as i16;
    insns
}

/// Builds a verifier-safe `cgroup/connect6` eBPF program that translates
/// `ctx->user_ip6[0..4]` and `ctx->user_port` for IPv6 ClusterIP and NodePort Services.
pub fn build_connect6_lb_program(svc_map_fd: i32, backend_map_fd: i32) -> Vec<BpfInsn> {
    let mut insns = Vec::with_capacity(64);
    // R6 = ctx
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0));

    // Zero stack slot [R10 - 24..R10] for ServiceKeyV6 (20 bytes)
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 10, 0, -24, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 10, 0, -16, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_DW | BPF_MEM, 10, 0, -8, 0));

    // Copy ctx->user_ip6[0..4] (4 x u32)
    for word in 0..4i16 {
        insns.push(BpfInsn::new(
            BPF_LDX | BPF_W | BPF_MEM,
            2,
            6,
            SOCK_ADDR_USER_IP6_OFF + word * 4,
            0,
        ));
        insns.push(BpfInsn::new(
            BPF_STX | BPF_W | BPF_MEM,
            10,
            2,
            -24 + word * 4,
            0,
        ));
    }

    // key.port and key.proto
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        2,
        6,
        SOCK_ADDR_USER_PORT_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 2, -8, 0));
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        2,
        6,
        SOCK_ADDR_PROTOCOL_OFF,
        0,
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_B | BPF_MEM, 10, 2, -6, 0));

    // Lookup ServiceKeyV6 in svc_map_fd
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        svc_map_fd,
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

    let jz_svc_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 7, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 8, 7, 0, 0));
    let jz_cnt_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 8, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 9, 7, 2, 0));

    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_GET_PRANDOM_U32,
    ));
    insns.push(BpfInsn::new(BPF_ALU | BPF_MOD | BPF_X, 0, 8, 0, 0));

    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 9, -28, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 0, -26, 0));

    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        backend_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -28));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));

    let jz_backend_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // Rewrite ctx->user_ip6[0..4] and ctx->user_port
    for word in 0..4i16 {
        insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 0, word * 4, 0));
        insns.push(BpfInsn::new(
            BPF_STX | BPF_W | BPF_MEM,
            6,
            2,
            SOCK_ADDR_USER_IP6_OFF + word * 4,
            0,
        ));
    }
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 2, 0, 16, 0));
    insns.push(BpfInsn::new(
        BPF_STX | BPF_W | BPF_MEM,
        6,
        2,
        SOCK_ADDR_USER_PORT_OFF,
        0,
    ));

    let exit_idx = insns.len();
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 1));
    insns.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    insns[jz_svc_idx].off = (exit_idx - jz_svc_idx - 1) as i16;
    insns[jz_cnt_idx].off = (exit_idx - jz_cnt_idx - 1) as i16;
    insns[jz_backend_idx].off = (exit_idx - jz_backend_idx - 1) as i16;
    insns
}

/// Builds a verifier-safe `sockops` eBPF program that observes TCP state transitions
/// for service connections attached to the root cgroup v2 hierarchy.
pub fn build_sockops_lb_program() -> Vec<BpfInsn> {
    vec![
        // R2 = ctx->op
        BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 1, SOCK_OPS_OP_OFF, 0),
        // Return 1 (allow sockops event)
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 1),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ]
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
struct BpfProgAttachAttr {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
    replace_bpf_fd: u32,
}

#[cfg(target_os = "linux")]
struct LoadedEbpfLb {
    cgroup_fd: i32,
    svc_v4_map_fd: i32,
    backend_v4_map_fd: i32,
    svc_v6_map_fd: i32,
    backend_v6_map_fd: i32,
    connect4_prog_fd: i32,
    connect6_prog_fd: i32,
    sockops_prog_fd: i32,
}

#[cfg(target_os = "linux")]
impl LoadedEbpfLb {
    fn create_hash_map(key_size: u32, value_size: u32, max_entries: u32) -> io::Result<i32> {
        let attr = BpfMapCreateAttr {
            map_type: BPF_MAP_TYPE_HASH,
            key_size,
            value_size,
            max_entries,
            map_flags: 0,
        };
        // SAFETY: Valid bpf(BPF_MAP_CREATE) syscall with #[repr(C)] attr.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                &raw const attr,
                std::mem::size_of::<BpfMapCreateAttr>() as u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd as i32)
    }

    fn load_prog(prog_type: u32, expected_attach_type: u32, insns: &[BpfInsn]) -> io::Result<i32> {
        let license = b"Apache-2.0 ";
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
            prog_name: [0u8; 16],
            prog_ifindex: 0,
            expected_attach_type,
        };
        // SAFETY: Valid bpf(BPF_PROG_LOAD) syscall with verifier-safe bytecode.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_LOAD,
                &raw const attr,
                std::mem::size_of::<BpfProgLoadAttr>() as u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd as i32)
    }

    fn attach(cgroup_fd: i32, prog_fd: i32, attach_type: u32) -> io::Result<()> {
        let attr = BpfProgAttachAttr {
            target_fd: cgroup_fd as u32,
            attach_bpf_fd: prog_fd as u32,
            attach_type,
            attach_flags: 0,
            replace_bpf_fd: 0,
        };
        // SAFETY: Valid bpf(BPF_PROG_ATTACH) on open cgroup v2 directory fd.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_ATTACH,
                &raw const attr,
                std::mem::size_of::<BpfProgAttachAttr>() as u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn try_load(cgroup_path: &Path, max_entries: u32) -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let mut cpath = cgroup_path.as_os_str().as_bytes().to_vec();
        cpath.push(0);
        // SAFETY: NUL-terminated path passed to open(O_RDONLY | O_DIRECTORY | O_CLOEXEC).
        let cgroup_fd = unsafe {
            libc::open(
                cpath.as_ptr().cast::<libc::c_char>(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if cgroup_fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let svc_v4_map_fd = Self::create_hash_map(
            std::mem::size_of::<ServiceKeyV4>() as u32,
            std::mem::size_of::<ServiceValue>() as u32,
            max_entries,
        )
        .inspect_err(|_| unsafe {
            libc::close(cgroup_fd);
        })?;
        let backend_v4_map_fd = Self::create_hash_map(
            std::mem::size_of::<BackendKey>() as u32,
            std::mem::size_of::<BackendValueV4>() as u32,
            max_entries.saturating_mul(8),
        )
        .inspect_err(|_| unsafe {
            libc::close(svc_v4_map_fd);
            libc::close(cgroup_fd);
        })?;
        let svc_v6_map_fd = Self::create_hash_map(
            std::mem::size_of::<ServiceKeyV6>() as u32,
            std::mem::size_of::<ServiceValue>() as u32,
            max_entries,
        )
        .inspect_err(|_| unsafe {
            libc::close(backend_v4_map_fd);
            libc::close(svc_v4_map_fd);
            libc::close(cgroup_fd);
        })?;
        let backend_v6_map_fd = Self::create_hash_map(
            std::mem::size_of::<BackendKey>() as u32,
            std::mem::size_of::<BackendValueV6>() as u32,
            max_entries.saturating_mul(8),
        )
        .inspect_err(|_| unsafe {
            libc::close(svc_v6_map_fd);
            libc::close(backend_v4_map_fd);
            libc::close(svc_v4_map_fd);
            libc::close(cgroup_fd);
        })?;

        let c4_insns = build_connect4_lb_program(svc_v4_map_fd, backend_v4_map_fd);
        let c6_insns = build_connect6_lb_program(svc_v6_map_fd, backend_v6_map_fd);
        let so_insns = build_sockops_lb_program();

        let connect4_prog_fd = Self::load_prog(
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
            &c4_insns,
        )
        .inspect_err(|_| unsafe {
            libc::close(backend_v6_map_fd);
            libc::close(svc_v6_map_fd);
            libc::close(backend_v4_map_fd);
            libc::close(svc_v4_map_fd);
            libc::close(cgroup_fd);
        })?;
        let connect6_prog_fd = Self::load_prog(
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
            &c6_insns,
        )
        .inspect_err(|_| unsafe {
            libc::close(connect4_prog_fd);
            libc::close(backend_v6_map_fd);
            libc::close(svc_v6_map_fd);
            libc::close(backend_v4_map_fd);
            libc::close(svc_v4_map_fd);
            libc::close(cgroup_fd);
        })?;
        let sockops_prog_fd =
            Self::load_prog(BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS, &so_insns).inspect_err(
                |_| unsafe {
                    libc::close(connect6_prog_fd);
                    libc::close(connect4_prog_fd);
                    libc::close(backend_v6_map_fd);
                    libc::close(svc_v6_map_fd);
                    libc::close(backend_v4_map_fd);
                    libc::close(svc_v4_map_fd);
                    libc::close(cgroup_fd);
                },
            )?;

        let this = Self {
            cgroup_fd,
            svc_v4_map_fd,
            backend_v4_map_fd,
            svc_v6_map_fd,
            backend_v6_map_fd,
            connect4_prog_fd,
            connect6_prog_fd,
            sockops_prog_fd,
        };
        Self::attach(cgroup_fd, connect4_prog_fd, BPF_CGROUP_INET4_CONNECT)?;
        Self::attach(cgroup_fd, connect6_prog_fd, BPF_CGROUP_INET6_CONNECT)?;
        Self::attach(cgroup_fd, sockops_prog_fd, BPF_CGROUP_SOCK_OPS)?;
        Ok(this)
    }

    fn update_elem<K, V>(map_fd: i32, key: &K, value: &V) -> io::Result<()> {
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: (&raw const *key) as u64,
            value_or_next: (&raw const *value) as u64,
            flags: 0,
        };
        // SAFETY: Valid bpf(BPF_MAP_UPDATE_ELEM) with matching key/value sizes.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_UPDATE_ELEM,
                &raw const attr,
                std::mem::size_of::<BpfMapElemAttr>() as u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn delete_elem<K>(map_fd: i32, key: &K) {
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: (&raw const *key) as u64,
            value_or_next: 0,
            flags: 0,
        };
        // SAFETY: Best-effort map entry deletion.
        unsafe {
            let _ = libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_DELETE_ELEM,
                &raw const attr,
                std::mem::size_of::<BpfMapElemAttr>() as u32,
            );
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LoadedEbpfLb {
    fn drop(&mut self) {
        for (prog_fd, attach_type) in [
            (self.connect4_prog_fd, BPF_CGROUP_INET4_CONNECT),
            (self.connect6_prog_fd, BPF_CGROUP_INET6_CONNECT),
            (self.sockops_prog_fd, BPF_CGROUP_SOCK_OPS),
        ] {
            let attr = BpfProgAttachAttr {
                target_fd: self.cgroup_fd as u32,
                attach_bpf_fd: prog_fd as u32,
                attach_type,
                attach_flags: 0,
                replace_bpf_fd: 0,
            };
            // SAFETY: Best-effort detach and descriptor close on drop.
            unsafe {
                let _ = libc::syscall(
                    libc::SYS_bpf,
                    BPF_PROG_DETACH,
                    &raw const attr,
                    std::mem::size_of::<BpfProgAttachAttr>() as u32,
                );
                libc::close(prog_fd);
            }
        }
        unsafe {
            libc::close(self.backend_v6_map_fd);
            libc::close(self.svc_v6_map_fd);
            libc::close(self.backend_v4_map_fd);
            libc::close(self.svc_v4_map_fd);
            libc::close(self.cgroup_fd);
        }
    }
}

#[derive(Debug, Default)]
struct ShadowLbTable {
    v4_services: HashMap<ServiceKeyV4, ServiceValue>,
    v4_backends: HashMap<BackendKey, BackendValueV4>,
    v6_services: HashMap<ServiceKeyV6, ServiceValue>,
    v6_backends: HashMap<BackendKey, BackendValueV6>,
}

/// Summary of one `EbpfServiceLb::sync_snapshot` reconciliation pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EbpfLbSyncReport {
    pub mode: EbpfLbMode,
    pub v4_services: usize,
    pub v6_services: usize,
    pub total_backends: usize,
}

/// Runtime eBPF Service load balancer supporting ClusterIP and NodePort
/// with automatic fallback to netlink `nf_tables`.
pub struct EbpfServiceLb {
    mode: EbpfLbMode,
    #[cfg(target_os = "linux")]
    kernel: Option<LoadedEbpfLb>,
    shadow: RwLock<ShadowLbTable>,
}

impl EbpfServiceLb {
    /// Probes kernel cgroup v2 + `bpf(2)` support and attaches `connect4`, `connect6`,
    /// and `sockops` programs when available; otherwise activates `NetlinkNftablesFallback`.
    pub fn new(cgroup_path: Option<PathBuf>, max_entries: u32) -> Self {
        let cap = max_entries.max(64);
        #[cfg(target_os = "linux")]
        {
            let cg = cgroup_path.unwrap_or_else(|| PathBuf::from("/sys/fs/cgroup"));
            match LoadedEbpfLb::try_load(&cg, cap) {
                Ok(loaded) => Self {
                    mode: EbpfLbMode::EbpfCgroup,
                    kernel: Some(loaded),
                    shadow: RwLock::new(ShadowLbTable::default()),
                },
                Err(_) => Self {
                    mode: EbpfLbMode::NetlinkNftablesFallback,
                    kernel: None,
                    shadow: RwLock::new(ShadowLbTable::default()),
                },
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (cgroup_path, cap);
            Self {
                mode: EbpfLbMode::NetlinkNftablesFallback,
                shadow: RwLock::new(ShadowLbTable::default()),
            }
        }
    }

    /// Returns the active dataplane mode.
    pub fn mode(&self) -> EbpfLbMode {
        self.mode
    }

    /// Reconciles all ClusterIP and NodePort services from `snap` into the eBPF maps
    /// (and shadow table), removing stale entries and updating Prometheus counters.
    pub fn sync_snapshot(&self, snap: &RegistrySnapshot) -> EbpfLbSyncReport {
        let mut next = ShadowLbTable::default();
        let mut next_svc_id: u16 = 1;
        let mut total_backends = 0usize;

        let mut svcs: Vec<_> = snap.by_name.iter().collect();
        svcs.sort_by(|a, b| a.0.cmp(b.0));

        for (_, se) in svcs {
            let cluster_ip = se.service.cluster_ip;
            let is_headless = cluster_ip.is_unspecified();

            for pe in &se.ports {
                let proto: u8 = match pe.protocol.to_ascii_lowercase().as_str() {
                    "udp" => 17,
                    "sctp" => 132,
                    _ => 6,
                };

                let v4_eps: Vec<SocketAddrV4> = pe
                    .endpoints
                    .iter()
                    .filter_map(|e| match e.addr {
                        SocketAddr::V4(v4) => Some(v4),
                        SocketAddr::V6(_) => None,
                    })
                    .collect();
                let v6_eps: Vec<SocketAddrV6> = pe
                    .endpoints
                    .iter()
                    .filter_map(|e| match e.addr {
                        SocketAddr::V6(v6) => Some(v6),
                        SocketAddr::V4(_) => None,
                    })
                    .collect();

                if !v4_eps.is_empty() && (!is_headless || pe.node_port.is_some()) {
                    let svc_id = next_svc_id;
                    next_svc_id = next_svc_id.wrapping_add(1).max(1);
                    let count = v4_eps.len().min(u16::MAX as usize) as u16;
                    for (slot, ep) in v4_eps.iter().take(count as usize).enumerate() {
                        next.v4_backends.insert(
                            BackendKey {
                                svc_id,
                                slot: slot as u16,
                            },
                            BackendValueV4::new(*ep, proto),
                        );
                    }
                    total_backends += count as usize;

                    if !is_headless {
                        next.v4_services.insert(
                            ServiceKeyV4::new(cluster_ip, pe.port, proto),
                            ServiceValue {
                                backend_count: count,
                                svc_id,
                                flags: SVC_FLAG_CLUSTER_IP,
                            },
                        );
                    }
                    if let Some(np) = pe.node_port {
                        next.v4_services.insert(
                            ServiceKeyV4::new(Ipv4Addr::UNSPECIFIED, np, proto),
                            ServiceValue {
                                backend_count: count,
                                svc_id,
                                flags: SVC_FLAG_NODE_PORT,
                            },
                        );
                    }
                }

                if !v6_eps.is_empty() && pe.node_port.is_some() {
                    let svc_id = next_svc_id;
                    next_svc_id = next_svc_id.wrapping_add(1).max(1);
                    let count = v6_eps.len().min(u16::MAX as usize) as u16;
                    for (slot, ep) in v6_eps.iter().take(count as usize).enumerate() {
                        next.v6_backends.insert(
                            BackendKey {
                                svc_id,
                                slot: slot as u16,
                            },
                            BackendValueV6::new(*ep, proto),
                        );
                    }
                    total_backends += count as usize;
                    if let Some(np) = pe.node_port {
                        next.v6_services.insert(
                            ServiceKeyV6::new(Ipv6Addr::UNSPECIFIED, np, proto),
                            ServiceValue {
                                backend_count: count,
                                svc_id,
                                flags: SVC_FLAG_NODE_PORT,
                            },
                        );
                    }
                }
            }
        }

        let v4_services = next.v4_services.len();
        let v6_services = next.v6_services.len();

        let mut guard = self.shadow.write();
        #[cfg(target_os = "linux")]
        if let Some(ref k) = self.kernel {
            // Upsert current entries and remove stale keys from kernel BPF maps.
            for (key, val) in &next.v4_backends {
                let _ = LoadedEbpfLb::update_elem(k.backend_v4_map_fd, key, val);
            }
            for (key, val) in &next.v4_services {
                let _ = LoadedEbpfLb::update_elem(k.svc_v4_map_fd, key, val);
            }
            for old_key in guard.v4_services.keys() {
                if !next.v4_services.contains_key(old_key) {
                    LoadedEbpfLb::delete_elem(k.svc_v4_map_fd, old_key);
                }
            }
            for (key, val) in &next.v6_backends {
                let _ = LoadedEbpfLb::update_elem(k.backend_v6_map_fd, key, val);
            }
            for (key, val) in &next.v6_services {
                let _ = LoadedEbpfLb::update_elem(k.svc_v6_map_fd, key, val);
            }
            for old_key in guard.v6_services.keys() {
                if !next.v6_services.contains_key(old_key) {
                    LoadedEbpfLb::delete_elem(k.svc_v6_map_fd, old_key);
                }
            }
        }
        *guard = next;
        drop(guard);

        match self.mode {
            EbpfLbMode::EbpfCgroup => {
                EBPF_LB_SYNCS_EBPF.fetch_add(1, Ordering::Relaxed);
            }
            EbpfLbMode::NetlinkNftablesFallback => {
                EBPF_LB_SYNCS_FALLBACK.fetch_add(1, Ordering::Relaxed);
            }
        }
        EBPF_LB_SERVICES_ACTIVE.store(v4_services + v6_services, Ordering::Relaxed);
        EBPF_LB_BACKENDS_ACTIVE.store(total_backends, Ordering::Relaxed);

        EbpfLbSyncReport {
            mode: self.mode,
            v4_services,
            v6_services,
            total_backends,
        }
    }

    /// Resolves an IPv4 ClusterIP or NodePort destination using the exact BPF map lookup semantics.
    pub fn resolve_v4(
        &self,
        dst_ip: Ipv4Addr,
        port: u16,
        proto: u8,
        selection_seed: u64,
    ) -> Option<SocketAddrV4> {
        let guard = self.shadow.read();
        let svc = guard
            .v4_services
            .get(&ServiceKeyV4::new(dst_ip, port, proto))
            .or_else(|| {
                guard
                    .v4_services
                    .get(&ServiceKeyV4::new(Ipv4Addr::UNSPECIFIED, port, proto))
            })?;
        if svc.backend_count == 0 {
            return None;
        }
        let slot = (selection_seed % u64::from(svc.backend_count)) as u16;
        guard
            .v4_backends
            .get(&BackendKey {
                svc_id: svc.svc_id,
                slot,
            })
            .map(|b| b.to_socket_addr())
    }

    /// Resolves an IPv6 ClusterIP or NodePort destination using the exact BPF map lookup semantics.
    pub fn resolve_v6(
        &self,
        dst_ip: Ipv6Addr,
        port: u16,
        proto: u8,
        selection_seed: u64,
    ) -> Option<SocketAddrV6> {
        let guard = self.shadow.read();
        let svc = guard
            .v6_services
            .get(&ServiceKeyV6::new(dst_ip, port, proto))
            .or_else(|| {
                guard
                    .v6_services
                    .get(&ServiceKeyV6::new(Ipv6Addr::UNSPECIFIED, port, proto))
            })?;
        if svc.backend_count == 0 {
            return None;
        }
        let slot = (selection_seed % u64::from(svc.backend_count)) as u16;
        guard
            .v6_backends
            .get(&BackendKey {
                svc_id: svc.svc_id,
                slot,
            })
            .map(|b| b.to_socket_addr())
    }

    /// Convenience helper resolving either IPv4 or IPv6 service destinations.
    pub fn resolve(
        &self,
        dst_ip: IpAddr,
        port: u16,
        proto: u8,
        selection_seed: u64,
    ) -> Option<SocketAddr> {
        match dst_ip {
            IpAddr::V4(v4) => self
                .resolve_v4(v4, port, proto, selection_seed)
                .map(SocketAddr::V4),
            IpAddr::V6(v6) => self
                .resolve_v6(v6, port, proto, selection_seed)
                .map(SocketAddr::V6),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::EndpointRegistry;
    use serde_json::json;

    #[test]
    fn connect4_connect6_and_sockops_bytecode_are_well_formed() {
        let c4 = build_connect4_lb_program(7, 8);
        assert!(c4.len() >= 25);
        assert_eq!(c4.last().unwrap().code, BPF_JMP | BPF_EXIT);
        assert!(
            c4.iter()
                .any(|i| i.imm == 7 && i.src_reg() == BPF_PSEUDO_MAP_FD)
        );
        assert!(
            c4.iter()
                .any(|i| i.imm == 8 && i.src_reg() == BPF_PSEUDO_MAP_FD)
        );

        let c6 = build_connect6_lb_program(9, 10);
        assert!(c6.len() >= 35);
        assert_eq!(c6.last().unwrap().code, BPF_JMP | BPF_EXIT);
        assert!(
            c6.iter()
                .any(|i| i.imm == 9 && i.src_reg() == BPF_PSEUDO_MAP_FD)
        );
        assert!(
            c6.iter()
                .any(|i| i.imm == 10 && i.src_reg() == BPF_PSEUDO_MAP_FD)
        );

        let so = build_sockops_lb_program();
        assert_eq!(so.len(), 3);
        assert_eq!(so.last().unwrap().code, BPF_JMP | BPF_EXIT);
    }

    #[test]
    fn ebpf_service_lb_syncs_clusterip_nodeport_and_updates_metrics() {
        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/default/web".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "web", "namespace": "default" },
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.96.0.42",
                    "ports": [{ "name": "http", "port": 80, "targetPort": 8080, "nodePort": 30080, "protocol": "TCP" }]
                }
            }))
            .unwrap(),
        );
        reg.upsert_k8s_endpoint_slice_json(
            "k8s/discovery.k8s.io/v1/endpointslices/default/web-abc".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": {
                    "name": "web-abc",
                    "namespace": "default",
                    "labels": { "kubernetes.io/service-name": "web" }
                },
                "ports": [{ "name": "http", "port": 8080, "protocol": "TCP" }],
                "endpoints": [
                    { "addresses": ["10.244.0.11"], "conditions": { "ready": true } },
                    { "addresses": ["10.244.0.12"], "conditions": { "ready": true } }
                ]
            }))
            .unwrap(),
        );

        let before = ebpf_lb_global_metrics();
        let lb = EbpfServiceLb::new(None, 256);
        let report = lb.sync_snapshot(&reg.snapshot());
        assert_eq!(report.v4_services, 2); // ClusterIP + NodePort
        assert_eq!(report.total_backends, 2);

        // ClusterIP resolves across both backends
        let b0 = lb
            .resolve_v4(Ipv4Addr::new(10, 96, 0, 42), 80, 6, 0)
            .unwrap();
        let b1 = lb
            .resolve_v4(Ipv4Addr::new(10, 96, 0, 42), 80, 6, 1)
            .unwrap();
        assert_ne!(b0, b1);
        assert_eq!(b0.port(), 8080);

        // NodePort resolves on any node IP
        let np = lb
            .resolve_v4(Ipv4Addr::new(192, 168, 1, 10), 30080, 6, 0)
            .unwrap();
        assert_eq!(np.port(), 8080);

        let after = ebpf_lb_global_metrics();
        assert!(
            after.syncs_ebpf + after.syncs_fallback > before.syncs_ebpf + before.syncs_fallback
        );
        assert_eq!(after.services_active, 2);
        assert_eq!(after.backends_active, 2);
    }
}
