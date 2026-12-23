use socket2::{Domain, Protocol, Socket, Type};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetCapabilities {
    pub cap_bpf: bool,
    pub cap_net_admin: bool,
    pub bpf_syscall_ok: bool,
    pub reuseport_tcp: bool,
    pub reuseport_udp: bool,
    pub quickack: bool,
    pub splice_available: bool,
    pub active_dataplane: &'static str,
}

impl NetCapabilities {
    /// Probes kernel networking capabilities non-fatally at startup.
    /// Automatically selects the portable `userspace-l4` dataplane on rootless/restricted hosts.
    pub fn probe() -> Self {
        let (cap_bpf, cap_net_admin) = probe_linux_caps();
        let bpf_syscall_ok = probe_bpf_syscall();
        let reuseport_tcp = probe_reuseport(Type::STREAM, Protocol::TCP);
        let reuseport_udp = probe_reuseport(Type::DGRAM, Protocol::UDP);
        let quickack = probe_tcp_quickack();
        let splice_available = cfg!(target_os = "linux");

        let active_dataplane = if cap_bpf && cap_net_admin && bpf_syscall_ok {
            "ebpf-capable(userspace-l4)"
        } else {
            "userspace-l4"
        };

        Self {
            cap_bpf,
            cap_net_admin,
            bpf_syscall_ok,
            reuseport_tcp,
            reuseport_udp,
            quickack,
            splice_available,
            active_dataplane,
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_caps() -> (bool, bool) {
    // CAP_NET_ADMIN = bit 12, CAP_BPF = bit 39
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return (false, false);
    };
    let cap_eff = status
        .lines()
        .find(|l| l.starts_with("CapEff:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .unwrap_or(0);
    let cap_net_admin = (cap_eff & (1u64 << 12)) != 0;
    let cap_bpf = (cap_eff & (1u64 << 39)) != 0;
    (cap_bpf, cap_net_admin)
}

#[cfg(not(target_os = "linux"))]
fn probe_linux_caps() -> (bool, bool) {
    (false, false)
}

#[cfg(target_os = "linux")]
fn probe_bpf_syscall() -> bool {
    // Probe bpf(BPF_MAP_CREATE=0) with zeroed attr; if EPERM/ENOSYS/EACCES -> unavailable.
    let attr = [0u8; 64];
    let ret = unsafe { libc::syscall(libc::SYS_bpf, 0i32, attr.as_ptr(), attr.len() as u32) };
    if ret >= 0 {
        unsafe {
            libc::close(ret as i32);
        }
        return true;
    }
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    // EINVAL means the kernel accepted the syscall (didn't reject with EPERM/EACCES/ENOSYS)
    err == libc::EINVAL
}

#[cfg(not(target_os = "linux"))]
fn probe_bpf_syscall() -> bool {
    false
}

fn probe_reuseport(ty: Type, proto: Protocol) -> bool {
    let Ok(sock) = Socket::new(Domain::IPV4, ty, Some(proto)) else {
        return false;
    };
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    {
        sock.set_reuse_port(true).is_ok()
    }
    #[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
    {
        let _ = sock;
        false
    }
}

fn probe_tcp_quickack() -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
            return false;
        };
        let val: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&raw const val).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}
