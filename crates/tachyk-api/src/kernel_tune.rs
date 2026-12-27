use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};

pub const SOCKET_BUF_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelCapabilities {
    pub cpu_count: usize,
    pub timerslack_1ns: bool,
    pub core_pinning: bool,
    pub reuseport: bool,
    pub quickack: bool,
    pub thp_madvise: bool,
    pub mlock: bool,
}

/// Probes and applies portable, best-effort process-level OS optimizations.
/// Never fails or panics when running in unprivileged containers or restricted kernels.
pub fn probe_and_apply_process_tuning(request_mlock: bool) -> KernelCapabilities {
    let cpu_count = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);

    #[cfg(target_os = "linux")]
    let timerslack_1ns = unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1, 0, 0, 0) == 0 };
    #[cfg(not(target_os = "linux"))]
    let timerslack_1ns = false;

    #[cfg(target_os = "linux")]
    let core_pinning = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0
    };
    #[cfg(not(target_os = "linux"))]
    let core_pinning = false;

    let (reuseport, quickack) = probe_socket_features();

    #[cfg(target_os = "linux")]
    let thp_madvise = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
        .map(|s| s.contains("[madvise]") || s.contains("[always]"))
        .unwrap_or(false);
    #[cfg(not(target_os = "linux"))]
    let thp_madvise = false;

    #[cfg(target_os = "linux")]
    let mlock = if request_mlock {
        unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) == 0 }
    } else {
        false
    };
    #[cfg(not(target_os = "linux"))]
    let mlock = {
        let _ = request_mlock;
        false
    };

    KernelCapabilities {
        cpu_count,
        timerslack_1ns,
        core_pinning,
        reuseport,
        quickack,
        thp_madvise,
        mlock,
    }
}

fn probe_socket_features() -> (bool, bool) {
    let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
        return (false, false);
    };
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    let reuseport = sock.set_reuse_port(true).is_ok();
    #[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
    let reuseport = false;

    #[cfg(target_os = "linux")]
    let quickack = {
        use std::os::fd::AsRawFd;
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
    };
    #[cfg(not(target_os = "linux"))]
    let quickack = false;

    (reuseport, quickack)
}

/// Applies TCP_NODELAY, 512 KiB buffers, and Linux TCP_QUICKACK on an active TCP stream.
#[inline]
pub fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    set_tcp_quickack(stream);
}

/// Re-applies Linux TCP_QUICKACK (the Linux kernel resets quickack mode after ACKs).
#[inline]
pub fn set_tcp_quickack(stream: &TcpStream) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let val: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&raw const val).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
    }
}

/// Creates a tuned TCP listener with SO_REUSEADDR, best-effort SO_REUSEPORT, TCP_NODELAY,
/// and 512 KiB send/receive buffers. Returns `(TcpListener, reuseport_active)`.
pub fn bind_tuned_tcp_listener(
    addr: SocketAddr,
    enable_reuseport: bool,
) -> io::Result<(TcpListener, bool)> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;

    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    let reuseport_active = if enable_reuseport {
        sock.set_reuse_port(true).is_ok()
    } else {
        false
    };
    #[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
    let reuseport_active = {
        let _ = enable_reuseport;
        false
    };

    let _ = sock.set_tcp_nodelay(true);
    let _ = sock.set_send_buffer_size(SOCKET_BUF_BYTES);
    let _ = sock.set_recv_buffer_size(SOCKET_BUF_BYTES);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;

    let std_listener: std::net::TcpListener = sock.into();
    let listener = TcpListener::from_std(std_listener)?;
    Ok((listener, reuseport_active))
}

/// Probes the running Linux kernel's Landlock LSM ABI version via
/// `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`.
///
/// Returns `0` on non-Linux platforms or when Landlock is disabled/unsupported.
/// Requires no capabilities and never panics.
pub fn probe_landlock_abi_version() -> u32 {
    #[cfg(target_os = "linux")]
    {
        const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1 << 0;
        // SAFETY: Querying the Landlock ABI version with NULL attr and size 0 is a
        // side-effect-free kernel query documented in landlock_create_ruleset(2).
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if ret > 0 {
            u32::try_from(ret).unwrap_or(0)
        } else {
            0
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(test)]
mod landlock_tests {
    use super::*;

    #[test]
    fn landlock_abi_probe_is_non_fatal() {
        let abi = probe_landlock_abi_version();
        // ABI version is 0 when disabled, or >= 1 on Linux 5.13+ with Landlock enabled.
        assert!(abi <= 64);
    }
}
