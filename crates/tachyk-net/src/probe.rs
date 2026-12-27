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
    pub rtnetlink_available: bool,
    pub nftables_netlink_available: bool,
    pub active_dataplane: &'static str,
    pub service_dataplane: &'static str,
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
        let splice_available = probe_splice_available();
        let rtnetlink_available = crate::netlink::probe_rtnetlink_available();
        let nftables_netlink_available = crate::netlink::probe_nf_tables_available();

        let active_dataplane = if cap_bpf && cap_net_admin && bpf_syscall_ok {
            "ebpf-capable(userspace-l4)"
        } else {
            "userspace-l4"
        };
        let service_dataplane = if cap_bpf && cap_net_admin && bpf_syscall_ok {
            "ebpf"
        } else if nftables_netlink_available {
            "nftables"
        } else {
            "iptables"
        };

        Self {
            cap_bpf,
            cap_net_admin,
            bpf_syscall_ok,
            reuseport_tcp,
            reuseport_udp,
            quickack,
            splice_available,
            rtnetlink_available,
            nftables_netlink_available,
            active_dataplane,
            service_dataplane,
        }
    }
}

/// Probes at runtime whether the kernel supports non-blocking `pipe2` + `splice(2)`
/// zero-copy data transfer. Returns `false` on non-Linux hosts or when blocked by seccomp.
pub fn probe_splice_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::RawFd;
        use std::ptr;

        struct PipePair([RawFd; 2]);
        impl PipePair {
            fn new() -> Option<Self> {
                let mut fds = [-1 as RawFd; 2];
                // SAFETY: `fds` points to a valid 2-element RawFd array.
                let rc =
                    unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
                if rc == 0 { Some(Self(fds)) } else { None }
            }
        }
        impl Drop for PipePair {
            fn drop(&mut self) {
                // SAFETY: Both descriptors were created by `pipe2` and are owned by `PipePair`.
                unsafe {
                    if self.0[0] >= 0 {
                        libc::close(self.0[0]);
                    }
                    if self.0[1] >= 0 {
                        libc::close(self.0[1]);
                    }
                }
            }
        }

        let Some(p1) = PipePair::new() else {
            return false;
        };
        let Some(p2) = PipePair::new() else {
            return false;
        };

        let payload = *b"tkyk";
        // SAFETY: `p1.0[1]` is a valid open pipe write fd and `payload` has 4 bytes.
        let written = unsafe {
            libc::write(
                p1.0[1],
                payload.as_ptr().cast::<libc::c_void>(),
                payload.len(),
            )
        };
        if written != payload.len() as isize {
            return false;
        }

        // SAFETY: Both `p1.0[0]` and `p2.0[1]` are valid open pipe fds with null offsets.
        let spliced = unsafe {
            libc::splice(
                p1.0[0],
                ptr::null_mut(),
                p2.0[1],
                ptr::null_mut(),
                payload.len(),
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        if spliced != payload.len() as isize {
            return false;
        }

        let mut out = [0u8; 4];
        // SAFETY: `p2.0[0]` is a valid open pipe read fd and `out` has 4 writable bytes.
        let read =
            unsafe { libc::read(p2.0[0], out.as_mut_ptr().cast::<libc::c_void>(), out.len()) };
        read == payload.len() as isize && out == payload
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splice_runtime_probe_matches_capabilities() {
        let caps = NetCapabilities::probe();
        assert_eq!(caps.splice_available, probe_splice_available());
        #[cfg(target_os = "linux")]
        assert!(caps.splice_available);
    }
}
