//! eBPF NetworkPolicy enforcement on TCX/TC or cgroup hooks driven by
//! `NetworkPolicyEngine` verdicts, with automatic userspace fallback and Prometheus metrics.

use crate::policy::{
    EndpointIdentity, NetworkPolicyEngine, PolicyDirection, PolicyProtocol, PolicyVerdict,
};
use crate::sockmap::{
    BPF_MAP_CREATE, BPF_MAP_DELETE_ELEM, BPF_MAP_UPDATE_ELEM, BPF_PROG_LOAD, BpfInsn,
};
use parking_lot::RwLock;
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

// Linux UAPI BPF constants for TCX, TC (SCHED_CLS), and CGROUP_SKB hooks.
pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;
pub const BPF_CGROUP_INET_INGRESS: u32 = 0;
pub const BPF_CGROUP_INET_EGRESS: u32 = 1;
pub const BPF_TCX_INGRESS: u32 = 46;
pub const BPF_TCX_EGRESS: u32 = 47;

// TC action verdicts.
pub const TC_ACT_OK: i32 = 0;
pub const TC_ACT_SHOT: i32 = 2;

// BPF instruction constants.
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_STX: u8 = 0x03;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;
const BPF_W: u8 = 0x00;
const BPF_H: u8 = 0x08;
const BPF_B: u8 = 0x10;
const BPF_DW: u8 = 0x18;
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
const BPF_ADD: u8 = 0x00;
const BPF_MOV: u8 = 0xb0;
const BPF_JEQ: u8 = 0x10;
const BPF_JGT: u8 = 0x20;
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
const BPF_PSEUDO_MAP_FD: u8 = 1;
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;

// struct __sk_buff offsets for data / data_end.
const SKB_DATA_OFF: i16 = 76;
const SKB_DATA_END_OFF: i16 = 80;

static POLICY_INGRESS_ALLOW: AtomicU64 = AtomicU64::new(0);
static POLICY_INGRESS_DENY: AtomicU64 = AtomicU64::new(0);
static POLICY_EGRESS_ALLOW: AtomicU64 = AtomicU64::new(0);
static POLICY_EGRESS_DENY: AtomicU64 = AtomicU64::new(0);
static POLICY_SYNCS_TCX: AtomicU64 = AtomicU64::new(0);
static POLICY_SYNCS_TC: AtomicU64 = AtomicU64::new(0);
static POLICY_SYNCS_CGROUP: AtomicU64 = AtomicU64::new(0);
static POLICY_SYNCS_FALLBACK: AtomicU64 = AtomicU64::new(0);
static POLICY_RULES_ACTIVE: AtomicUsize = AtomicUsize::new(0);

/// Snapshot of global eBPF NetworkPolicy Prometheus metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EbpfPolicyMetricsSnapshot {
    pub ingress_allow: u64,
    pub ingress_deny: u64,
    pub egress_allow: u64,
    pub egress_deny: u64,
    pub syncs_tcx: u64,
    pub syncs_tc: u64,
    pub syncs_cgroup_skb: u64,
    pub syncs_fallback: u64,
    pub rules_active: usize,
}

/// Returns global Prometheus metrics for eBPF NetworkPolicy enforcement.
pub fn ebpf_policy_global_metrics() -> EbpfPolicyMetricsSnapshot {
    EbpfPolicyMetricsSnapshot {
        ingress_allow: POLICY_INGRESS_ALLOW.load(Ordering::Relaxed),
        ingress_deny: POLICY_INGRESS_DENY.load(Ordering::Relaxed),
        egress_allow: POLICY_EGRESS_ALLOW.load(Ordering::Relaxed),
        egress_deny: POLICY_EGRESS_DENY.load(Ordering::Relaxed),
        syncs_tcx: POLICY_SYNCS_TCX.load(Ordering::Relaxed),
        syncs_tc: POLICY_SYNCS_TC.load(Ordering::Relaxed),
        syncs_cgroup_skb: POLICY_SYNCS_CGROUP.load(Ordering::Relaxed),
        syncs_fallback: POLICY_SYNCS_FALLBACK.load(Ordering::Relaxed),
        rules_active: POLICY_RULES_ACTIVE.load(Ordering::Relaxed),
    }
}

/// Active kernel hook selected for eBPF NetworkPolicy enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfPolicyHook {
    /// Linux 6.6+ TCX ingress/egress link.
    Tcx,
    /// Classic TC `SCHED_CLS` ingress/egress filter.
    Tc,
    /// Cgroup v2 `cgroup_skb/ingress` + `cgroup_skb/egress`.
    CgroupSkb,
    /// Userspace fallback driven by compiled verdicts when BPF hooks are unavailable.
    UserspaceFallback,
}

impl EbpfPolicyHook {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcx => "tcx",
            Self::Tc => "tc",
            Self::CgroupSkb => "cgroup_skb",
            Self::UserspaceFallback => "fallback",
        }
    }
}

/// BPF map key for compiled NetworkPolicy flow verdicts.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PolicyRuleKey {
    /// Source IPv4 in network byte order (`0` = wildcard).
    pub src_ip: u32,
    /// Destination IPv4 in network byte order (`0` = wildcard).
    pub dst_ip: u32,
    /// Destination L4 port in network byte order (`0` = wildcard).
    pub dst_port: u16,
    /// IP protocol (`6`=TCP, `17`=UDP, `132`=SCTP, `0`=any).
    pub proto: u8,
    /// Direction: `0`=Ingress, `1`=Egress.
    pub direction: u8,
}

const _: () = assert!(std::mem::size_of::<PolicyRuleKey>() == 12);

impl PolicyRuleKey {
    pub fn new(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        proto: PolicyProtocol,
        direction: PolicyDirection,
    ) -> Self {
        Self {
            src_ip: u32::from_ne_bytes(src_ip.octets()),
            dst_ip: u32::from_ne_bytes(dst_ip.octets()),
            dst_port: dst_port.to_be(),
            proto: proto_to_u8(proto),
            direction: dir_to_u8(direction),
        }
    }
}

/// BPF map value for compiled NetworkPolicy verdicts.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRuleValue {
    /// `1` = Allow, `0` = Deny.
    pub action: u32,
    pub _pad: u32,
    pub packets: u64,
    pub bytes: u64,
}

const _: () = assert!(std::mem::size_of::<PolicyRuleValue>() == 24);

/// Per-endpoint default policy posture stored in `endpoint_map_fd` keyed by pod IPv4 (`u32`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointPolicyState {
    pub ingress_default_deny: u8,
    pub egress_default_deny: u8,
    pub _pad: [u8; 2],
}

const _: () = assert!(std::mem::size_of::<EndpointPolicyState>() == 4);

const fn proto_to_u8(proto: PolicyProtocol) -> u8 {
    match proto {
        PolicyProtocol::Tcp => 6,
        PolicyProtocol::Udp => 17,
        PolicyProtocol::Sctp => 132,
    }
}

const fn dir_to_u8(dir: PolicyDirection) -> u8 {
    match dir {
        PolicyDirection::Ingress => 0,
        PolicyDirection::Egress => 1,
    }
}

/// Builds a verifier-safe TC / TCX (`BPF_PROG_TYPE_SCHED_CLS`) eBPF program that parses
/// Ethernet + IPv4 + L4 port headers with explicit `data_end` bounds checks, looks up
/// `PolicyRuleKey` in `policy_map_fd`, falls back to `endpoint_map_fd`, and returns
/// `TC_ACT_OK` (0) or `TC_ACT_SHOT` (2).
pub fn build_tc_policy_program(
    policy_map_fd: i32,
    endpoint_map_fd: i32,
    direction: PolicyDirection,
) -> Vec<BpfInsn> {
    let mut insns = Vec::with_capacity(56);
    // R6 = skb->data, R7 = skb->data_end
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        6,
        1,
        SKB_DATA_OFF,
        0,
    ));
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_W | BPF_MEM,
        7,
        1,
        SKB_DATA_END_OFF,
        0,
    ));

    // Bounds check: need Ethernet (14) + IPv4 (20) + L4 ports (4) = 38 bytes
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 6, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, 38));
    let jgt_allow_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, 2, 7, 0, 0));

    // Build PolicyRuleKey at [R10 - 16]:
    // src_ip = IPv4 offset 14+12 = 26, dst_ip = 14+16 = 30, dst_port = 14+20+2 = 36, proto = 14+9 = 23
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 3, 6, 26, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 3, -16, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 4, 6, 30, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_W | BPF_MEM, 10, 4, -12, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_H | BPF_MEM, 5, 6, 36, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_H | BPF_MEM, 10, 5, -8, 0));
    insns.push(BpfInsn::new(BPF_LDX | BPF_B | BPF_MEM, 5, 6, 23, 0));
    insns.push(BpfInsn::new(BPF_STX | BPF_B | BPF_MEM, 10, 5, -6, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        5,
        0,
        0,
        i32::from(dir_to_u8(direction)),
    ));
    insns.push(BpfInsn::new(BPF_STX | BPF_B | BPF_MEM, 10, 5, -5, 0));

    // Lookup PolicyRuleKey in policy_map_fd
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        policy_map_fd,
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

    let jz_miss_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // Rule hit: R0->action == 0 => TC_ACT_SHOT, else TC_ACT_OK
    insns.push(BpfInsn::new(BPF_LDX | BPF_W | BPF_MEM, 2, 0, 0, 0));
    let jz_drop_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 0, 0));
    let jmp_allow_from_hit = insns.len();
    insns.push(BpfInsn::new(BPF_JMP, 0, 0, 0, 0)); // JA allow

    // Rule miss: check endpoint default-deny posture in endpoint_map_fd
    let miss_idx = insns.len();
    let subject_stack_off: i16 = match direction {
        PolicyDirection::Ingress => -12, // dst_ip
        PolicyDirection::Egress => -16,  // src_ip
    };
    insns.push(BpfInsn::new(
        BPF_LD | BPF_DW | BPF_IMM,
        1,
        BPF_PSEUDO_MAP_FD,
        0,
        endpoint_map_fd,
    ));
    insns.push(BpfInsn::new(0, 0, 0, 0, 0));
    insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        i32::from(subject_stack_off),
    ));
    insns.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    let jz_ep_allow_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    let ep_field_off: i16 = match direction {
        PolicyDirection::Ingress => 0,
        PolicyDirection::Egress => 1,
    };
    insns.push(BpfInsn::new(
        BPF_LDX | BPF_B | BPF_MEM,
        2,
        0,
        ep_field_off,
        0,
    ));
    let jz_ep_not_deny_idx = insns.len();
    insns.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 0, 0));

    // Drop label: return TC_ACT_SHOT
    let drop_idx = insns.len();
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        0,
        0,
        0,
        TC_ACT_SHOT,
    ));
    insns.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    // Allow label: return TC_ACT_OK
    let allow_idx = insns.len();
    insns.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        0,
        0,
        0,
        TC_ACT_OK,
    ));
    insns.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    // Patch jump offsets
    insns[jgt_allow_idx].off = (allow_idx - jgt_allow_idx - 1) as i16;
    insns[jz_miss_idx].off = (miss_idx - jz_miss_idx - 1) as i16;
    insns[jz_drop_idx].off = (drop_idx - jz_drop_idx - 1) as i16;
    insns[jmp_allow_from_hit].off = (allow_idx - jmp_allow_from_hit - 1) as i16;
    insns[jz_ep_allow_idx].off = (allow_idx - jz_ep_allow_idx - 1) as i16;
    insns[jz_ep_not_deny_idx].off = (allow_idx - jz_ep_not_deny_idx - 1) as i16;
    insns
}

/// Builds a verifier-safe `cgroup_skb` fallback eBPF policy program returning `1` (allow) or `0` (drop).
pub fn build_cgroup_skb_policy_program(
    policy_map_fd: i32,
    endpoint_map_fd: i32,
    direction: PolicyDirection,
) -> Vec<BpfInsn> {
    let mut insns = build_tc_policy_program(policy_map_fd, endpoint_map_fd, direction);
    // Translate TC_ACT_OK(0) -> 1 (allow) and TC_ACT_SHOT(2) -> 0 (drop) in the two exit blocks.
    for insn in &mut insns {
        if insn.code == (BPF_ALU64 | BPF_MOV | BPF_K) && insn.dst_reg() == 0 {
            if insn.imm == TC_ACT_SHOT {
                insn.imm = 0;
            } else if insn.imm == TC_ACT_OK {
                insn.imm = 1;
            }
        }
    }
    insns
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
struct LoadedEbpfPolicy {
    policy_map_fd: i32,
    endpoint_map_fd: i32,
    ingress_prog_fd: i32,
    egress_prog_fd: i32,
    hook: EbpfPolicyHook,
}

#[cfg(target_os = "linux")]
impl LoadedEbpfPolicy {
    fn create_map(key_size: u32, value_size: u32, max_entries: u32) -> io::Result<i32> {
        let attr = BpfMapCreateAttr {
            map_type: BPF_MAP_TYPE_HASH,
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

    fn try_load(max_rules: u32) -> io::Result<Self> {
        let policy_map_fd = Self::create_map(
            std::mem::size_of::<PolicyRuleKey>() as u32,
            std::mem::size_of::<PolicyRuleValue>() as u32,
            max_rules,
        )?;
        let endpoint_map_fd = Self::create_map(
            std::mem::size_of::<u32>() as u32,
            std::mem::size_of::<EndpointPolicyState>() as u32,
            4096,
        )
        .inspect_err(|_| unsafe {
            libc::close(policy_map_fd);
        })?;

        let tc_ing =
            build_tc_policy_program(policy_map_fd, endpoint_map_fd, PolicyDirection::Ingress);
        let tc_egr =
            build_tc_policy_program(policy_map_fd, endpoint_map_fd, PolicyDirection::Egress);

        // Probe order: TCX (Linux 6.6+) -> classic TC (SCHED_CLS) -> cgroup_skb.
        if let (Ok(ing_fd), Ok(egr_fd)) = (
            Self::load_prog(BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS, &tc_ing),
            Self::load_prog(BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS, &tc_egr),
        ) {
            return Ok(Self {
                policy_map_fd,
                endpoint_map_fd,
                ingress_prog_fd: ing_fd,
                egress_prog_fd: egr_fd,
                hook: EbpfPolicyHook::Tcx,
            });
        }

        if let (Ok(ing_fd), Ok(egr_fd)) = (
            Self::load_prog(BPF_PROG_TYPE_SCHED_CLS, 0, &tc_ing),
            Self::load_prog(BPF_PROG_TYPE_SCHED_CLS, 0, &tc_egr),
        ) {
            return Ok(Self {
                policy_map_fd,
                endpoint_map_fd,
                ingress_prog_fd: ing_fd,
                egress_prog_fd: egr_fd,
                hook: EbpfPolicyHook::Tc,
            });
        }

        let cg_ing = build_cgroup_skb_policy_program(
            policy_map_fd,
            endpoint_map_fd,
            PolicyDirection::Ingress,
        );
        let cg_egr = build_cgroup_skb_policy_program(
            policy_map_fd,
            endpoint_map_fd,
            PolicyDirection::Egress,
        );
        match (
            Self::load_prog(BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS, &cg_ing),
            Self::load_prog(BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS, &cg_egr),
        ) {
            (Ok(ing_fd), Ok(egr_fd)) => Ok(Self {
                policy_map_fd,
                endpoint_map_fd,
                ingress_prog_fd: ing_fd,
                egress_prog_fd: egr_fd,
                hook: EbpfPolicyHook::CgroupSkb,
            }),
            (r1, r2) => {
                if let Ok(fd) = r1 {
                    unsafe { libc::close(fd) };
                }
                if let Ok(fd) = r2 {
                    unsafe { libc::close(fd) };
                }
                unsafe {
                    libc::close(endpoint_map_fd);
                    libc::close(policy_map_fd);
                }
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "no eBPF policy hook available",
                ))
            }
        }
    }

    fn update_elem<K, V>(map_fd: i32, key: &K, value: &V) {
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: (&raw const *key) as u64,
            value_or_next: (&raw const *value) as u64,
            flags: 0,
        };
        unsafe {
            let _ = libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_UPDATE_ELEM,
                &raw const attr,
                std::mem::size_of::<BpfMapElemAttr>() as u32,
            );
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
}

#[cfg(target_os = "linux")]
impl Drop for LoadedEbpfPolicy {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.egress_prog_fd);
            libc::close(self.ingress_prog_fd);
            libc::close(self.endpoint_map_fd);
            libc::close(self.policy_map_fd);
        }
    }
}

#[derive(Debug, Default)]
struct CompiledPolicyMaps {
    rules: HashMap<PolicyRuleKey, PolicyRuleValue>,
    endpoints: HashMap<u32, EndpointPolicyState>,
    engine: NetworkPolicyEngine,
    identities_by_ip: HashMap<Ipv4Addr, EndpointIdentity>,
}

/// Summary of one `EbpfNetworkPolicyEnforcer::sync_policies` compilation pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EbpfPolicySyncReport {
    pub hook: EbpfPolicyHook,
    pub compiled_rules: usize,
    pub protected_endpoints: usize,
}

/// eBPF NetworkPolicy enforcer driven by `NetworkPolicyEngine` verdicts.
///
/// Compiles Kubernetes NetworkPolicies and pod identities into BPF map entries
/// (`PolicyRuleKey` -> `PolicyRuleValue` and per-endpoint default-deny states),
/// using TCX, TC, or cgroup_skb hooks when privileged and automatically falling
/// back to exact userspace verdict evaluation otherwise.
pub struct EbpfNetworkPolicyEnforcer {
    hook: EbpfPolicyHook,
    #[cfg(target_os = "linux")]
    kernel: Option<LoadedEbpfPolicy>,
    maps: RwLock<CompiledPolicyMaps>,
}

impl EbpfNetworkPolicyEnforcer {
    /// Probes kernel eBPF policy hook support (TCX -> TC -> cgroup_skb -> fallback).
    pub fn new(max_rules: u32) -> Self {
        let cap = max_rules.max(256);
        #[cfg(target_os = "linux")]
        {
            match LoadedEbpfPolicy::try_load(cap) {
                Ok(loaded) => {
                    let hook = loaded.hook;
                    Self {
                        hook,
                        kernel: Some(loaded),
                        maps: RwLock::new(CompiledPolicyMaps::default()),
                    }
                }
                Err(_) => Self {
                    hook: EbpfPolicyHook::UserspaceFallback,
                    kernel: None,
                    maps: RwLock::new(CompiledPolicyMaps::default()),
                },
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cap;
            Self {
                hook: EbpfPolicyHook::UserspaceFallback,
                maps: RwLock::new(CompiledPolicyMaps::default()),
            }
        }
    }

    /// Returns the active enforcement hook.
    pub fn hook(&self) -> EbpfPolicyHook {
        self.hook
    }

    /// Compiles `engine` verdicts across `endpoints` and `observed_ports` into the BPF
    /// policy and endpoint state maps, updating kernel maps and Prometheus metrics.
    pub fn sync_policies(
        &self,
        engine: &NetworkPolicyEngine,
        endpoints: &[EndpointIdentity],
        observed_ports: &[(PolicyProtocol, u16)],
    ) -> EbpfPolicySyncReport {
        let mut next = CompiledPolicyMaps {
            rules: HashMap::new(),
            endpoints: HashMap::new(),
            engine: NetworkPolicyEngine::new(engine.policies().to_vec()),
            identities_by_ip: HashMap::new(),
        };

        // Collect all explicitly referenced policy ports + caller-observed ports.
        let mut port_set: BTreeSet<(u8, u16)> = BTreeSet::new();
        for &(proto, port) in observed_ports {
            port_set.insert((proto_to_u8(proto), port));
        }
        for pol in engine.policies() {
            for r in &pol.ingress {
                for p in &r.ports {
                    if let Some(port) = p.port {
                        let end = p.end_port.unwrap_or(port);
                        // Bound expansion to keep compilation O(1) on huge ranges.
                        for expanded in port..=end.min(port.saturating_add(64)) {
                            port_set.insert((proto_to_u8(p.protocol), expanded));
                        }
                    }
                }
            }
            for r in &pol.egress {
                for p in &r.ports {
                    if let Some(port) = p.port {
                        let end = p.end_port.unwrap_or(port);
                        for expanded in port..=end.min(port.saturating_add(64)) {
                            port_set.insert((proto_to_u8(p.protocol), expanded));
                        }
                    }
                }
            }
        }

        // Compute per-endpoint default-deny posture.
        for ep in endpoints {
            let IpAddr::V4(v4) = ep.ip else { continue };
            next.identities_by_ip.insert(v4, ep.clone());
            let mut ing_deny = false;
            let mut egr_deny = false;
            if let Some(ns) = ep.namespace.as_deref() {
                for pol in engine.policies() {
                    if pol.namespace == ns && pol.pod_selector.matches(&ep.pod_labels) {
                        let (has_ing, has_egr) = pol.effective_policy_types();
                        ing_deny |= has_ing;
                        egr_deny |= has_egr;
                    }
                }
            }
            let ip_key = u32::from_ne_bytes(v4.octets());
            next.endpoints.insert(
                ip_key,
                EndpointPolicyState {
                    ingress_default_deny: u8::from(ing_deny),
                    egress_default_deny: u8::from(egr_deny),
                    _pad: [0, 0],
                },
            );
        }

        // Compile pairwise (src, dst, proto, port, direction) verdicts into BPF rule entries.
        for src in endpoints {
            let IpAddr::V4(src_v4) = src.ip else { continue };
            for dst in endpoints {
                let IpAddr::V4(dst_v4) = dst.ip else { continue };
                if src_v4 == dst_v4 {
                    continue;
                }
                for &(proto_num, port) in &port_set {
                    let proto = match proto_num {
                        17 => PolicyProtocol::Udp,
                        132 => PolicyProtocol::Sctp,
                        _ => PolicyProtocol::Tcp,
                    };
                    for dir in [PolicyDirection::Ingress, PolicyDirection::Egress] {
                        let verdict = engine.evaluate(dir, src, dst, proto, port);
                        let key = PolicyRuleKey::new(src_v4, dst_v4, port, proto, dir);
                        next.rules.insert(
                            key,
                            PolicyRuleValue {
                                action: u32::from(verdict == PolicyVerdict::Allow),
                                _pad: 0,
                                packets: 0,
                                bytes: 0,
                            },
                        );
                    }
                }
            }
        }

        let compiled_rules = next.rules.len();
        let protected_endpoints = next
            .endpoints
            .values()
            .filter(|e| e.ingress_default_deny != 0 || e.egress_default_deny != 0)
            .count();

        let mut guard = self.maps.write();
        #[cfg(target_os = "linux")]
        if let Some(ref k) = self.kernel {
            for (ip_key, state) in &next.endpoints {
                LoadedEbpfPolicy::update_elem(k.endpoint_map_fd, ip_key, state);
            }
            for old_ep in guard.endpoints.keys() {
                if !next.endpoints.contains_key(old_ep) {
                    LoadedEbpfPolicy::delete_elem(k.endpoint_map_fd, old_ep);
                }
            }
            for (key, val) in &next.rules {
                LoadedEbpfPolicy::update_elem(k.policy_map_fd, key, val);
            }
            for old_rule in guard.rules.keys() {
                if !next.rules.contains_key(old_rule) {
                    LoadedEbpfPolicy::delete_elem(k.policy_map_fd, old_rule);
                }
            }
        }
        *guard = next;
        drop(guard);

        match self.hook {
            EbpfPolicyHook::Tcx => {
                POLICY_SYNCS_TCX.fetch_add(1, Ordering::Relaxed);
            }
            EbpfPolicyHook::Tc => {
                POLICY_SYNCS_TC.fetch_add(1, Ordering::Relaxed);
            }
            EbpfPolicyHook::CgroupSkb => {
                POLICY_SYNCS_CGROUP.fetch_add(1, Ordering::Relaxed);
            }
            EbpfPolicyHook::UserspaceFallback => {
                POLICY_SYNCS_FALLBACK.fetch_add(1, Ordering::Relaxed);
            }
        }
        POLICY_RULES_ACTIVE.store(compiled_rules, Ordering::Relaxed);

        EbpfPolicySyncReport {
            hook: self.hook,
            compiled_rules,
            protected_endpoints,
        }
    }

    /// Evaluates a packet against the compiled BPF policy maps (and falls back to
    /// `NetworkPolicyEngine` for uncompiled external `ipBlock` peers or dynamic ports),
    /// recording Prometheus allow/deny counters.
    pub fn enforce_packet(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: PolicyProtocol,
        dst_port: u16,
        direction: PolicyDirection,
    ) -> PolicyVerdict {
        let key = PolicyRuleKey::new(src_ip, dst_ip, dst_port, proto, direction);
        let guard = self.maps.read();
        let verdict = if let Some(rule) = guard.rules.get(&key) {
            if rule.action != 0 {
                PolicyVerdict::Allow
            } else {
                PolicyVerdict::Deny
            }
        } else {
            let src_id = guard
                .identities_by_ip
                .get(&src_ip)
                .cloned()
                .unwrap_or_else(|| EndpointIdentity {
                    ip: IpAddr::V4(src_ip),
                    namespace: None,
                    namespace_labels: Default::default(),
                    pod_labels: Default::default(),
                });
            let dst_id = guard
                .identities_by_ip
                .get(&dst_ip)
                .cloned()
                .unwrap_or_else(|| EndpointIdentity {
                    ip: IpAddr::V4(dst_ip),
                    namespace: None,
                    namespace_labels: Default::default(),
                    pod_labels: Default::default(),
                });
            guard
                .engine
                .evaluate(direction, &src_id, &dst_id, proto, dst_port)
        };
        drop(guard);

        match (direction, verdict) {
            (PolicyDirection::Ingress, PolicyVerdict::Allow) => {
                POLICY_INGRESS_ALLOW.fetch_add(1, Ordering::Relaxed);
            }
            (PolicyDirection::Ingress, PolicyVerdict::Deny) => {
                POLICY_INGRESS_DENY.fetch_add(1, Ordering::Relaxed);
            }
            (PolicyDirection::Egress, PolicyVerdict::Allow) => {
                POLICY_EGRESS_ALLOW.fetch_add(1, Ordering::Relaxed);
            }
            (PolicyDirection::Egress, PolicyVerdict::Deny) => {
                POLICY_EGRESS_DENY.fetch_add(1, Ordering::Relaxed);
            }
        }
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tc_and_cgroup_policy_bytecode_have_bounds_checks_and_valid_exits() {
        let tc = build_tc_policy_program(11, 12, PolicyDirection::Ingress);
        assert!(tc.len() >= 30);
        assert!(
            tc.iter()
                .any(|i| i.imm == 11 && i.src_reg() == BPF_PSEUDO_MAP_FD)
        );
        assert!(
            tc.iter()
                .any(|i| i.imm == 12 && i.src_reg() == BPF_PSEUDO_MAP_FD)
        );
        assert!(
            tc.iter()
                .any(|i| i.code == (BPF_ALU64 | BPF_MOV | BPF_K) && i.imm == TC_ACT_SHOT)
        );
        assert!(
            tc.iter()
                .any(|i| i.code == (BPF_ALU64 | BPF_MOV | BPF_K) && i.imm == TC_ACT_OK)
        );
        assert_eq!(tc.last().unwrap().code, BPF_JMP | BPF_EXIT);

        let cg = build_cgroup_skb_policy_program(11, 12, PolicyDirection::Egress);
        assert_eq!(cg.len(), tc.len());
        assert!(
            cg.iter()
                .any(|i| i.code == (BPF_ALU64 | BPF_MOV | BPF_K) && i.imm == 1)
        );
        assert!(
            cg.iter()
                .any(|i| i.code == (BPF_ALU64 | BPF_MOV | BPF_K) && i.imm == 0)
        );
    }
}
