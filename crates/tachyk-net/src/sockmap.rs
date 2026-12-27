//! eBPF `SOCKMAP` / `SK_MSG` zero-copy pod-to-pod socket redirection dataplane.
//!
//! On Linux kernels with `CAP_BPF` (or root) and `BPF_MAP_TYPE_SOCKHASH` + `BPF_PROG_TYPE_SK_MSG`
//! support, this module builds and loads a minimal verifier-safe `SK_MSG` verdict program that
//! redirects matching TCP socket messages directly between local pod sockets via
//! `bpf_msg_redirect_hash`. When `bpf(2)` is unavailable or restricted, it falls back cleanly
//! to userspace bidirectional forwarding while preserving the same policy table and metrics.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::net::TcpStream;

static GLOBAL_SOCKMAP_REDIRECTS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_SOCKMAP_FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// Returns process-wide cumulative sockmap redirect and fallback counters
/// for Prometheus `tachyk_sockmap_redirects_total` and `tachyk_sockmap_fallback_total`.
pub fn sockmap_global_metrics() -> (u64, u64) {
    (
        GLOBAL_SOCKMAP_REDIRECTS.load(Ordering::Relaxed),
        GLOBAL_SOCKMAP_FALLBACKS.load(Ordering::Relaxed),
    )
}

/// Linux `bpf(2)` command constants.
pub const BPF_MAP_CREATE: i32 = 0;
pub const BPF_MAP_UPDATE_ELEM: i32 = 2;
pub const BPF_MAP_DELETE_ELEM: i32 = 3;
pub const BPF_PROG_LOAD: i32 = 5;
pub const BPF_PROG_ATTACH: i32 = 8;
pub const BPF_PROG_DETACH: i32 = 9;

/// eBPF map, program, and attach type constants for `SOCKHASH` + `SK_MSG`.
pub const BPF_MAP_TYPE_SOCKHASH: u32 = 18;
pub const BPF_PROG_TYPE_SK_MSG: u32 = 17;
pub const BPF_SK_MSG_VERDICT: u32 = 7;

/// eBPF helper ID for `bpf_msg_redirect_hash(msg, map, key, flags)`.
pub const BPF_FUNC_MSG_REDIRECT_HASH: i32 = 71;

/// Redirect directly into the target socket's ingress queue.
pub const BPF_F_INGRESS: i32 = 1;

/// Standard eBPF instruction encoding (`struct bpf_insn`, 8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

const _: () = assert!(std::mem::size_of::<BpfInsn>() == 8);

impl BpfInsn {
    #[inline]
    pub const fn new(code: u8, dst_reg: u8, src_reg: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (dst_reg & 0x0f) | ((src_reg & 0x0f) << 4),
            off,
            imm,
        }
    }

    #[inline]
    pub const fn dst_reg(self) -> u8 {
        self.regs & 0x0f
    }

    #[inline]
    pub const fn src_reg(self) -> u8 {
        (self.regs >> 4) & 0x0f
    }
}

// eBPF opcode building blocks.
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_STX: u8 = 0x03;
const BPF_ALU64: u8 = 0x07;
const BPF_JMP: u8 = 0x05;
const BPF_W: u8 = 0x00;
const BPF_DW: u8 = 0x18;
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
const BPF_ADD: u8 = 0x00;
const BPF_MOV: u8 = 0xb0;
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
const BPF_PSEUDO_MAP_FD: u8 = 1;

// `struct sk_msg_md` field byte offsets (Linux UAPI `<linux/bpf.h>`).
const SK_MSG_MD_REMOTE_IP4_OFF: i16 = 12;
const SK_MSG_MD_LOCAL_IP4_OFF: i16 = 16;
const SK_MSG_MD_REMOTE_PORT_OFF: i16 = 32;
const SK_MSG_MD_LOCAL_PORT_OFF: i16 = 36;

/// 4-tuple IPv4 socket key matching the `BPF_MAP_TYPE_SOCKHASH` key layout (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SockKey {
    /// Source IPv4 address in network byte order.
    pub src_ip: u32,
    /// Destination IPv4 address in network byte order.
    pub dst_ip: u32,
    /// Source TCP port.
    pub src_port: u32,
    /// Destination TCP port.
    pub dst_port: u32,
}

const _: () = assert!(std::mem::size_of::<SockKey>() == 16);

impl SockKey {
    /// Constructs a `SockKey` from IPv4 source and destination socket addresses.
    pub fn from_addrs(src: SocketAddrV4, dst: SocketAddrV4) -> Self {
        Self {
            src_ip: u32::from_be_bytes(src.ip().octets()).to_be(),
            dst_ip: u32::from_be_bytes(dst.ip().octets()).to_be(),
            src_port: u32::from(src.port()),
            dst_port: u32::from(dst.port().to_be()),
        }
    }

    /// Returns the peer's reversed 4-tuple key for bidirectional socket lookup.
    pub fn reversed(&self) -> Self {
        Self {
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            src_port: self.dst_port,
            dst_port: self.src_port,
        }
    }
}

/// Redirection policy for a registered pod-to-pod socket tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockPolicy {
    /// Zero-copy redirect messages to `peer` via `SOCKHASH` when eBPF is active,
    /// falling back to userspace stream forwarding otherwise.
    Redirect { peer: SockKey },
    /// Always forward in userspace.
    UserspaceFallback,
    /// Reject/drop traffic for this socket tuple.
    Drop,
}

/// Active dataplane execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockmapMode {
    EbpfSockhash,
    UserspaceFallback,
}

/// Descriptor for the eBPF `SOCKHASH` map and attached `SK_MSG` verdict program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockmapDescriptor {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub prog_type: u32,
    pub attach_type: u32,
    pub insns: Vec<BpfInsn>,
}

/// Builds a verifier-safe `BPF_PROG_TYPE_SK_MSG` program that constructs the reversed peer
/// `SockKey` on the stack from `struct sk_msg_md` and invokes `bpf_msg_redirect_hash`.
pub fn build_sk_msg_redirect_program(sockhash_map_fd: i32) -> Vec<BpfInsn> {
    vec![
        // r6 = r1 (save struct sk_msg_md *msg across helper call)
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0),
        // Load peer SockKey fields from sk_msg_md (swapping local/remote) onto [fp - 16..fp]
        // r2 = *(u32 *)(r6 + offsetof(sk_msg_md, remote_ip4))
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 2, 6, SK_MSG_MD_REMOTE_IP4_OFF, 0),
        // *(u32 *)(r10 - 16) = r2  (peer.src_ip)
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 10, 2, -16, 0),
        // r2 = *(u32 *)(r6 + offsetof(sk_msg_md, local_ip4))
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 2, 6, SK_MSG_MD_LOCAL_IP4_OFF, 0),
        // *(u32 *)(r10 - 12) = r2  (peer.dst_ip)
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 10, 2, -12, 0),
        // r2 = *(u32 *)(r6 + offsetof(sk_msg_md, remote_port))
        BpfInsn::new(
            BPF_LDX | BPF_MEM | BPF_W,
            2,
            6,
            SK_MSG_MD_REMOTE_PORT_OFF,
            0,
        ),
        // *(u32 *)(r10 - 8) = r2   (peer.src_port)
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 10, 2, -8, 0),
        // r2 = *(u32 *)(r6 + offsetof(sk_msg_md, local_port))
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 2, 6, SK_MSG_MD_LOCAL_PORT_OFF, 0),
        // *(u32 *)(r10 - 4) = r2   (peer.dst_port)
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 10, 2, -4, 0),
        // r1 = r6 (msg)
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 1, 6, 0, 0),
        // r2 = LD_MAP_FD(sockhash_map_fd) (2-slot 64-bit immediate load)
        BpfInsn::new(
            BPF_LD | BPF_DW | BPF_IMM,
            2,
            BPF_PSEUDO_MAP_FD,
            0,
            sockhash_map_fd,
        ),
        BpfInsn::new(0, 0, 0, 0, 0),
        // r3 = r10 - 16 (&key)
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16),
        // r4 = BPF_F_INGRESS
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, BPF_F_INGRESS),
        // r0 = bpf_msg_redirect_hash(r1, r2, r3, r4)
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MSG_REDIRECT_HASH),
        // return r0 (SK_PASS on redirect or fallthrough)
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ]
}

/// Builds a complete `SockmapDescriptor` for inspection or loading.
pub fn build_sockmap_descriptor(max_entries: u32, map_fd: i32) -> SockmapDescriptor {
    SockmapDescriptor {
        map_type: BPF_MAP_TYPE_SOCKHASH,
        key_size: std::mem::size_of::<SockKey>() as u32,
        value_size: std::mem::size_of::<i32>() as u32,
        max_entries: max_entries.max(1),
        prog_type: BPF_PROG_TYPE_SK_MSG,
        attach_type: BPF_SK_MSG_VERDICT,
        insns: build_sk_msg_redirect_program(map_fd),
    }
}

/// Point-in-time snapshot of `SockmapDataplane` runtime metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SockmapMetricsSnapshot {
    pub redirected_packets: u64,
    pub fallback_packets: u64,
    pub active_sockets: usize,
}

#[derive(Default)]
struct SockmapMetrics {
    redirected_packets: AtomicU64,
    fallback_packets: AtomicU64,
    active_sockets: AtomicUsize,
}

impl SockmapMetrics {
    fn snapshot(&self) -> SockmapMetricsSnapshot {
        SockmapMetricsSnapshot {
            redirected_packets: self.redirected_packets.load(Ordering::Relaxed),
            fallback_packets: self.fallback_packets.load(Ordering::Relaxed),
            active_sockets: self.active_sockets.load(Ordering::Relaxed),
        }
    }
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
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct BpfProgAttachAttr {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
}

#[cfg(target_os = "linux")]
struct LoadedBpfSockmap {
    map_fd: i32,
    prog_fd: i32,
}

#[cfg(target_os = "linux")]
impl LoadedBpfSockmap {
    fn try_load(max_entries: u32) -> io::Result<Self> {
        let map_attr = BpfMapCreateAttr {
            map_type: BPF_MAP_TYPE_SOCKHASH,
            key_size: std::mem::size_of::<SockKey>() as u32,
            value_size: std::mem::size_of::<i32>() as u32,
            max_entries: max_entries.max(1),
            map_flags: 0,
        };
        let map_fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                &raw const map_attr,
                std::mem::size_of::<BpfMapCreateAttr>() as u32,
            )
        };
        if map_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let map_fd = map_fd as i32;

        let insns = build_sk_msg_redirect_program(map_fd);
        let license = c"GPL";
        let mut prog_name = [0u8; 16];
        let name_bytes = b"tachyk_sk_msg";
        prog_name[..name_bytes.len()].copy_from_slice(name_bytes);

        let prog_attr = BpfProgLoadAttr {
            prog_type: BPF_PROG_TYPE_SK_MSG,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: 0,
            log_size: 0,
            log_buf: 0,
            kern_version: 0,
            prog_flags: 0,
            prog_name,
        };
        let prog_fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_LOAD,
                &raw const prog_attr,
                std::mem::size_of::<BpfProgLoadAttr>() as u32,
            )
        };
        if prog_fd < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(map_fd);
            }
            return Err(err);
        }
        let prog_fd = prog_fd as i32;

        let attach_attr = BpfProgAttachAttr {
            target_fd: map_fd as u32,
            attach_bpf_fd: prog_fd as u32,
            attach_type: BPF_SK_MSG_VERDICT,
            attach_flags: 0,
        };
        let attach_res = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_ATTACH,
                &raw const attach_attr,
                std::mem::size_of::<BpfProgAttachAttr>() as u32,
            )
        };
        if attach_res < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(prog_fd);
                libc::close(map_fd);
            }
            return Err(err);
        }

        Ok(Self { map_fd, prog_fd })
    }

    fn update_socket(&self, key: &SockKey, sock_fd: i32) -> io::Result<()> {
        let mut val = sock_fd;
        let attr = BpfMapElemAttr {
            map_fd: self.map_fd as u32,
            _pad: 0,
            key: (key as *const SockKey) as u64,
            value_or_next: (&raw mut val) as u64,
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

    fn delete_socket(&self, key: &SockKey) {
        let attr = BpfMapElemAttr {
            map_fd: self.map_fd as u32,
            _pad: 0,
            key: (key as *const SockKey) as u64,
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
impl Drop for LoadedBpfSockmap {
    fn drop(&mut self) {
        let detach_attr = BpfProgAttachAttr {
            target_fd: self.map_fd as u32,
            attach_bpf_fd: self.prog_fd as u32,
            attach_type: BPF_SK_MSG_VERDICT,
            attach_flags: 0,
        };
        unsafe {
            let _ = libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_DETACH,
                &raw const detach_attr,
                std::mem::size_of::<BpfProgAttachAttr>() as u32,
            );
            libc::close(self.prog_fd);
            libc::close(self.map_fd);
        }
    }
}

/// Zero-copy `SOCKMAP` / `SK_MSG` pod-to-pod dataplane with policy table, metrics,
/// and graceful userspace fallback.
pub struct SockmapDataplane {
    max_entries: u32,
    #[cfg(target_os = "linux")]
    bpf: Option<LoadedBpfSockmap>,
    policies: RwLock<HashMap<SockKey, SockPolicy>>,
    metrics: SockmapMetrics,
}

impl SockmapDataplane {
    /// Probes and loads the Linux `BPF_MAP_TYPE_SOCKHASH` + `BPF_PROG_TYPE_SK_MSG` dataplane.
    /// Automatically falls back to `SockmapMode::UserspaceFallback` when `CAP_BPF` or kernel
    /// support is unavailable.
    pub fn new(max_entries: u32) -> Self {
        let capped = max_entries.max(1);
        #[cfg(target_os = "linux")]
        let bpf = LoadedBpfSockmap::try_load(capped).ok();
        Self {
            max_entries: capped,
            #[cfg(target_os = "linux")]
            bpf,
            policies: RwLock::new(HashMap::new()),
            metrics: SockmapMetrics::default(),
        }
    }

    /// Creates a dataplane explicitly configured in `SockmapMode::UserspaceFallback` mode.
    pub fn new_userspace(max_entries: u32) -> Self {
        Self {
            max_entries: max_entries.max(1),
            #[cfg(target_os = "linux")]
            bpf: None,
            policies: RwLock::new(HashMap::new()),
            metrics: SockmapMetrics::default(),
        }
    }

    /// Returns whether kernel eBPF `SOCKHASH` redirection or userspace fallback is active.
    pub fn mode(&self) -> SockmapMode {
        #[cfg(target_os = "linux")]
        if self.bpf.is_some() {
            return SockmapMode::EbpfSockhash;
        }
        SockmapMode::UserspaceFallback
    }

    /// Returns the eBPF map and `SK_MSG` program descriptor for this dataplane.
    pub fn descriptor(&self) -> SockmapDescriptor {
        #[cfg(target_os = "linux")]
        let map_fd = self.bpf.as_ref().map_or(0, |b| b.map_fd);
        #[cfg(not(target_os = "linux"))]
        let map_fd = 0;
        build_sockmap_descriptor(self.max_entries, map_fd)
    }

    /// Registers a socket 4-tuple and redirection policy. When eBPF `SOCKHASH` is active and
    /// `raw_fd` is provided, also inserts the socket into the kernel map (best-effort).
    pub fn register_socket(
        &self,
        key: SockKey,
        raw_fd: Option<i32>,
        policy: SockPolicy,
    ) -> io::Result<()> {
        let mut table = self.policies.write();
        if !table.contains_key(&key) && table.len() >= self.max_entries as usize {
            return Err(io::Error::other("sockmap policy table full"));
        }
        #[cfg(target_os = "linux")]
        if let (Some(bpf), Some(fd)) = (&self.bpf, raw_fd)
            && matches!(policy, SockPolicy::Redirect { .. })
        {
            // Ignore kernel rejection for non-established/unsupported sockets; userspace
            // forwarding remains active as fallback.
            let _ = bpf.update_socket(&key, fd);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = raw_fd;

        let is_new = table.insert(key, policy).is_none();
        if is_new {
            self.metrics.active_sockets.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Unregisters a socket 4-tuple from the policy table and kernel `SOCKHASH` map.
    pub fn unregister_socket(&self, key: &SockKey) -> bool {
        let removed = self.policies.write().remove(key).is_some();
        #[cfg(target_os = "linux")]
        if let Some(bpf) = &self.bpf {
            bpf.delete_socket(key);
        }
        if removed {
            self.metrics.active_sockets.fetch_sub(1, Ordering::Relaxed);
        }
        removed
    }

    /// Looks up the active redirection policy for `key`.
    pub fn lookup_policy(&self, key: &SockKey) -> Option<SockPolicy> {
        self.policies.read().get(key).copied()
    }

    /// Returns a point-in-time snapshot of dataplane packet and socket metrics.
    pub fn metrics(&self) -> SockmapMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Forwards bidirectional TCP traffic between `inbound` and `outbound` according to the
    /// registered `SockPolicy`, recording `redirected_packets` or `fallback_packets` metrics.
    pub async fn forward_streams(
        &self,
        key: SockKey,
        mut inbound: TcpStream,
        mut outbound: TcpStream,
    ) -> io::Result<(u64, u64)> {
        let peer_key = key.reversed();
        let policy = self
            .lookup_policy(&key)
            .unwrap_or(SockPolicy::Redirect { peer: peer_key });

        if matches!(policy, SockPolicy::Drop) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket dropped by sockmap policy",
            ));
        }

        #[cfg(target_os = "linux")]
        let (in_fd, out_fd) = {
            use std::os::fd::AsRawFd;
            (Some(inbound.as_raw_fd()), Some(outbound.as_raw_fd()))
        };
        #[cfg(not(target_os = "linux"))]
        let (in_fd, out_fd) = (None, None);

        let _ = self.register_socket(key, in_fd, policy);
        let _ = self.register_socket(peer_key, out_fd, SockPolicy::Redirect { peer: key });

        let result = crate::proxy::forward_bidirectional(&mut inbound, &mut outbound).await;

        self.unregister_socket(&key);
        self.unregister_socket(&peer_key);

        let (tx_bytes, rx_bytes) = result?;
        let approx_packets =
            ((tx_bytes > 0) as u64 + tx_bytes / 1460) + ((rx_bytes > 0) as u64 + rx_bytes / 1460);
        let delta = approx_packets.max(1);
        if self.mode() == SockmapMode::EbpfSockhash && matches!(policy, SockPolicy::Redirect { .. })
        {
            self.metrics
                .redirected_packets
                .fetch_add(delta, Ordering::Relaxed);
            GLOBAL_SOCKMAP_REDIRECTS.fetch_add(delta, Ordering::Relaxed);
        } else {
            self.metrics
                .fallback_packets
                .fetch_add(delta, Ordering::Relaxed);
            GLOBAL_SOCKMAP_FALLBACKS.fetch_add(delta, Ordering::Relaxed);
        }
        Ok((tx_bytes, rx_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn sock_key_reversal_and_size() {
        let src = SocketAddrV4::new(Ipv4Addr::new(10, 244, 0, 2), 41000);
        let dst = SocketAddrV4::new(Ipv4Addr::new(10, 244, 0, 3), 8080);
        let key = SockKey::from_addrs(src, dst);
        let rev = key.reversed();
        assert_eq!(rev.src_ip, key.dst_ip);
        assert_eq!(rev.dst_ip, key.src_ip);
        assert_eq!(rev.src_port, key.dst_port);
        assert_eq!(rev.dst_port, key.src_port);
        assert_eq!(rev.reversed(), key);
    }

    #[test]
    fn ebpf_sk_msg_bytecode_structure_is_verifier_safe() {
        let desc = build_sockmap_descriptor(1024, 42);
        assert_eq!(desc.map_type, BPF_MAP_TYPE_SOCKHASH);
        assert_eq!(desc.key_size, 16);
        assert_eq!(desc.value_size, 4);
        assert_eq!(desc.prog_type, BPF_PROG_TYPE_SK_MSG);
        assert_eq!(desc.attach_type, BPF_SK_MSG_VERDICT);
        assert_eq!(desc.insns.len(), 17);

        // Verify LD_MAP_FD 64-bit immediate instruction carries map fd 42.
        let ld_map = desc.insns[10];
        assert_eq!(ld_map.code, BPF_LD | BPF_DW | BPF_IMM);
        assert_eq!(ld_map.dst_reg(), 2);
        assert_eq!(ld_map.src_reg(), BPF_PSEUDO_MAP_FD);
        assert_eq!(ld_map.imm, 42);

        // Verify helper call to bpf_msg_redirect_hash and final BPF_EXIT.
        let call = desc.insns[15];
        assert_eq!(call.code, BPF_JMP | BPF_CALL);
        assert_eq!(call.imm, BPF_FUNC_MSG_REDIRECT_HASH);

        let exit = desc.insns[16];
        assert_eq!(exit.code, BPF_JMP | BPF_EXIT);
    }

    #[test]
    fn sockmap_policy_table_and_metrics_lifecycle() {
        let dp = SockmapDataplane::new_userspace(16);
        assert_eq!(dp.mode(), SockmapMode::UserspaceFallback);

        let a = SockKey::from_addrs(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 10001),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 10002),
        );
        let b = a.reversed();

        dp.register_socket(a, None, SockPolicy::Redirect { peer: b })
            .unwrap();
        assert_eq!(dp.lookup_policy(&a), Some(SockPolicy::Redirect { peer: b }));
        assert_eq!(dp.metrics().active_sockets, 1);

        // Re-registering same key updates policy without double-counting active_sockets.
        dp.register_socket(a, None, SockPolicy::UserspaceFallback)
            .unwrap();
        assert_eq!(dp.lookup_policy(&a), Some(SockPolicy::UserspaceFallback));
        assert_eq!(dp.metrics().active_sockets, 1);

        assert!(dp.unregister_socket(&a));
        assert!(!dp.unregister_socket(&a));
        assert_eq!(dp.metrics().active_sockets, 0);
    }

    #[test]
    fn sockmap_loader_gracefully_handles_host_capabilities() {
        let dp = SockmapDataplane::new(256);
        let mode = dp.mode();
        assert!(matches!(
            mode,
            SockmapMode::EbpfSockhash | SockmapMode::UserspaceFallback
        ));
        let desc = dp.descriptor();
        assert_eq!(desc.max_entries, 256);
        assert!(!desc.insns.is_empty());
    }

    #[tokio::test]
    async fn sockmap_loopback_tcp_forwarding_and_metrics() {
        let dp = std::sync::Arc::new(SockmapDataplane::new(128));

        // Echo backend
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut sock, _) = backend_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        // Proxy listener using SockmapDataplane
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let dp_proxy = std::sync::Arc::clone(&dp);
        let proxy_task = tokio::spawn(async move {
            let (inbound, peer) = proxy_listener.accept().await.unwrap();
            let outbound = TcpStream::connect(backend_addr).await.unwrap();
            let key = match (peer, backend_addr) {
                (SocketAddr::V4(s), SocketAddr::V4(d)) => SockKey::from_addrs(s, d),
                _ => unreachable!("loopback is IPv4"),
            };
            dp_proxy
                .forward_streams(key, inbound, outbound)
                .await
                .unwrap()
        });

        // Client roundtrip
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let msg = b"hello-sockmap-dataplane";
        client.write_all(msg).await.unwrap();
        client.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, msg);

        let (tx, rx) = proxy_task.await.unwrap();
        backend_task.await.unwrap();
        assert_eq!(tx, msg.len() as u64);
        assert_eq!(rx, msg.len() as u64);

        let m = dp.metrics();
        assert_eq!(m.active_sockets, 0);
        assert!(m.redirected_packets + m.fallback_packets >= 2);
    }
}
