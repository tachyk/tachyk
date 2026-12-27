use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::{TcpListener, TcpStream};

pub const SOCKET_BUF_BYTES: usize = 512 * 1024;

static LANDLOCK_ENFORCED_SERVE: AtomicBool = AtomicBool::new(false);
static LANDLOCK_ENFORCED_AGENT: AtomicBool = AtomicBool::new(false);

/// Returns whether Landlock self-sandboxing is currently enforced for `tachyk serve`.
pub fn is_serve_landlock_enforced() -> bool {
    LANDLOCK_ENFORCED_SERVE.load(Ordering::Relaxed)
}

/// Returns whether Landlock self-sandboxing is currently enforced for `tachyk agent`.
pub fn is_agent_landlock_enforced() -> bool {
    LANDLOCK_ENFORCED_AGENT.load(Ordering::Relaxed)
}

/// Marks Landlock enforcement status for Prometheus metrics (`tachyk_landlock_enforced`).
pub fn record_landlock_enforced(component: &str, enforced: bool) {
    match component {
        "serve" => LANDLOCK_ENFORCED_SERVE.store(enforced, Ordering::Relaxed),
        "agent" => LANDLOCK_ENFORCED_AGENT.store(enforced, Ordering::Relaxed),
        _ => {}
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelCapabilities {
    pub cpu_count: usize,
    pub timerslack_1ns: bool,
    pub core_pinning: bool,
    pub reuseport: bool,
    pub quickack: bool,
    pub tcp_defer_accept: bool,
    pub tcp_fastopen: bool,
    pub thp_madvise: bool,
    pub mlock: bool,
    pub landlock_abi: u32,
    pub seccomp: bool,
}

/// Optional Linux socket tuning parameters for TCP listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpListenerTuneOptions {
    pub enable_reuseport: bool,
    /// When set on Linux, applies `TCP_DEFER_ACCEPT` (seconds) so the kernel
    /// only wakes `accept(2)` once the client has sent initial payload bytes.
    pub defer_accept_secs: Option<u32>,
    /// When set on Linux, applies best-effort `SO_BUSY_POLL` (microseconds).
    pub busy_poll_us: Option<u32>,
    /// When set on Linux, applies `TCP_FASTOPEN` queue length (e.g. 256).
    pub tcp_fastopen_qlen: Option<u32>,
    /// Optional explicit `SO_SNDBUF` size in bytes (defaults to `SOCKET_BUF_BYTES`).
    pub send_buf_bytes: Option<usize>,
    /// Optional explicit `SO_RCVBUF` size in bytes (defaults to `SOCKET_BUF_BYTES`).
    pub recv_buf_bytes: Option<usize>,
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

    let (reuseport, quickack, tcp_defer_accept, tcp_fastopen) = probe_socket_features();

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

    let landlock_abi = probe_landlock_abi_version();
    let seccomp = crate::seccomp::probe_seccomp_available();

    KernelCapabilities {
        cpu_count,
        timerslack_1ns,
        core_pinning,
        reuseport,
        quickack,
        tcp_defer_accept,
        tcp_fastopen,
        thp_madvise,
        mlock,
        landlock_abi,
        seccomp,
    }
}

/// Probes whether Linux `TCP_FASTOPEN` server-side option is accepted by the kernel.
pub fn probe_tcp_fastopen_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
            return false;
        };
        set_tcp_fastopen_fd(sock.as_raw_fd(), 16)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn probe_socket_features() -> (bool, bool, bool, bool) {
    let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
        return (false, false, false, false);
    };
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    let reuseport = sock.set_reuse_port(true).is_ok();
    #[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
    let reuseport = false;

    #[cfg(target_os = "linux")]
    let (quickack, tcp_defer_accept, tcp_fastopen) = {
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        let val: libc::c_int = 1;
        let qa = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&raw const val).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
        };
        let da = set_tcp_defer_accept_fd(fd, 5);
        let tfo = set_tcp_fastopen_fd(fd, 16);
        (qa, da, tfo)
    };
    #[cfg(not(target_os = "linux"))]
    let (quickack, tcp_defer_accept, tcp_fastopen) = (false, false, false);

    (reuseport, quickack, tcp_defer_accept, tcp_fastopen)
}

#[cfg(target_os = "linux")]
fn set_tcp_fastopen_fd(fd: std::os::fd::RawFd, qlen: u32) -> bool {
    let val = qlen.min(i32::MAX as u32) as libc::c_int;
    // SAFETY: `fd` is a valid TCP socket descriptor and `val` is a valid c_int.
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

#[cfg(target_os = "linux")]
fn set_tcp_defer_accept_fd(fd: std::os::fd::RawFd, secs: u32) -> bool {
    let val = secs.min(i32::MAX as u32) as libc::c_int;
    // SAFETY: `fd` is a valid TCP socket descriptor and `val` is a valid c_int.
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_DEFER_ACCEPT,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

#[cfg(target_os = "linux")]
fn set_so_busy_poll_fd(fd: std::os::fd::RawFd, micros: u32) -> bool {
    let val = micros.min(i32::MAX as u32) as libc::c_int;
    // SAFETY: `fd` is a valid socket descriptor and `val` is a valid c_int.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BUSY_POLL,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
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
    bind_tuned_tcp_listener_with_options(
        addr,
        TcpListenerTuneOptions {
            enable_reuseport,
            ..TcpListenerTuneOptions::default()
        },
    )
}

/// Creates a tuned TCP listener with optional Linux `TCP_DEFER_ACCEPT` and `SO_BUSY_POLL`.
/// Returns `(TcpListener, reuseport_active)`.
pub fn bind_tuned_tcp_listener_with_options(
    addr: SocketAddr,
    opts: TcpListenerTuneOptions,
) -> io::Result<(TcpListener, bool)> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;

    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    let reuseport_active = if opts.enable_reuseport {
        sock.set_reuse_port(true).is_ok()
    } else {
        false
    };
    #[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
    let reuseport_active = {
        let _ = opts.enable_reuseport;
        false
    };

    let _ = sock.set_tcp_nodelay(true);
    let _ = sock.set_send_buffer_size(opts.send_buf_bytes.unwrap_or(SOCKET_BUF_BYTES));
    let _ = sock.set_recv_buffer_size(opts.recv_buf_bytes.unwrap_or(SOCKET_BUF_BYTES));

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if let Some(secs) = opts.defer_accept_secs {
            let _ = set_tcp_defer_accept_fd(sock.as_raw_fd(), secs);
        }
        if let Some(us) = opts.busy_poll_us {
            let _ = set_so_busy_poll_fd(sock.as_raw_fd(), us);
        }
        if let Some(qlen) = opts.tcp_fastopen_qlen {
            let _ = set_tcp_fastopen_fd(sock.as_raw_fd(), qlen);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            opts.defer_accept_secs,
            opts.busy_poll_us,
            opts.tcp_fastopen_qlen,
        );
    }

    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;

    let std_listener: std::net::TcpListener = sock.into();
    let listener = TcpListener::from_std(std_listener)?;
    Ok((listener, reuseport_active))
}

/// Binds `count.max(1)` tuned `SO_REUSEPORT` TCP listeners on the same `SocketAddr`.
/// When `addr.port() == 0`, resolves the ephemeral port on the first listener and binds
/// the remaining listeners to that exact port. Falls back to a single listener if
/// `SO_REUSEPORT` is unavailable.
pub fn bind_multi_reuseport_listeners(
    addr: SocketAddr,
    count: usize,
    mut opts: TcpListenerTuneOptions,
) -> io::Result<Vec<TcpListener>> {
    let target = count.max(1);
    opts.enable_reuseport = target > 1 || opts.enable_reuseport;
    let (first, reuseport_active) = bind_tuned_tcp_listener_with_options(addr, opts)?;
    let bound_addr = first.local_addr()?;
    let mut listeners = Vec::with_capacity(if reuseport_active { target } else { 1 });
    listeners.push(first);
    if reuseport_active && target > 1 {
        for _ in 1..target {
            let (l, _) = bind_tuned_tcp_listener_with_options(bound_addr, opts)?;
            listeners.push(l);
        }
    }
    Ok(listeners)
}

/// Probes whether Linux `memfd_create(2)` is supported on this host.
pub fn probe_memfd_create_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        create_anonymous_memfd("tachyk-probe", false).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Creates an anonymous in-memory file backed by Linux `memfd_create(2)`
/// (`MFD_CLOEXEC | MFD_ALLOW_SEALING`), avoiding tmpfs or disk writes.
///
/// When `seal_size` is true, applies `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`
/// after creation (useful once an immutable buffer has been populated via
/// `seal_memfd_immutable`).
pub fn create_anonymous_memfd(name: &str, seal_size: bool) -> io::Result<std::fs::File> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::fd::FromRawFd;

        let clean = name.replace(' ', "_");
        let cname = CString::new(clean)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid memfd name"))?;
        let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        // SAFETY: `cname` is a valid NUL-terminated C string and `flags` are valid MFD_* flags.
        let fd = unsafe { libc::memfd_create(cname.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly allocated, owned file descriptor.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        if seal_size {
            seal_memfd_size(&file)?;
        }
        Ok(file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (name, seal_size);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "memfd_create is only supported on Linux",
        ))
    }
}

/// Seals a `memfd_create` file descriptor against shrinking, growing, and further seal changes.
pub fn seal_memfd_size(file: &std::fs::File) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        // SAFETY: `file.as_raw_fd()` is an open memfd descriptor created with MFD_ALLOW_SEALING.
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "memfd sealing is only supported on Linux",
        ))
    }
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

/// Declarative filesystem allow-list for Linux Landlock LSM self-sandboxing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LandlockPolicy {
    /// Directories or files allowed for read-only access (read file, read dir, execute).
    pub ro_paths: Vec<PathBuf>,
    /// Directories or files allowed for full read-write access (WAL, data dir, sockets, tmp).
    pub rw_paths: Vec<PathBuf>,
}

impl LandlockPolicy {
    /// Builds a default Landlock policy for `tachyk serve`, allowing read-write access
    /// to `data_dir` (plus any extra rw paths such as Unix socket parents or audit log
    /// directories) and read-only access to TLS certificates and standard system paths.
    pub fn for_serve(data_dir: PathBuf, extra_ro: Vec<PathBuf>, extra_rw: Vec<PathBuf>) -> Self {
        let mut ro_paths = vec![
            PathBuf::from("/etc/ssl"),
            PathBuf::from("/etc/ca-certificates"),
            PathBuf::from("/usr/share/ca-certificates"),
            PathBuf::from("/etc/resolv.conf"),
            PathBuf::from("/etc/hosts"),
            PathBuf::from("/proc/self"),
            PathBuf::from("/proc/pressure"),
            PathBuf::from("/sys/fs/cgroup"),
        ];
        ro_paths.extend(extra_ro);

        let mut rw_paths = vec![data_dir];
        rw_paths.extend(extra_rw);
        Self { ro_paths, rw_paths }
    }

    /// Builds a default Landlock policy for `tachyk agent`, allowing read-write access
    /// to `work_dir` and container runtime state while restricting unrelated host paths.
    pub fn for_agent(work_dir: PathBuf, extra_ro: Vec<PathBuf>, extra_rw: Vec<PathBuf>) -> Self {
        let mut ro_paths = vec![
            PathBuf::from("/usr"),
            PathBuf::from("/lib"),
            PathBuf::from("/lib64"),
            PathBuf::from("/bin"),
            PathBuf::from("/etc"),
            PathBuf::from("/proc"),
            PathBuf::from("/sys/fs/cgroup"),
        ];
        ro_paths.extend(extra_ro);

        let mut rw_paths = vec![work_dir];
        rw_paths.extend(extra_rw);
        Self { ro_paths, rw_paths }
    }
}

/// Outcome of applying Linux Landlock self-sandboxing and `PR_SET_NO_NEW_PRIVS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockEnforcementReport {
    pub abi_version: u32,
    pub no_new_privs: bool,
    pub enforced: bool,
    pub rules_added: usize,
    pub skipped_paths: usize,
    pub fallback_reason: Option<&'static str>,
}

/// Applies Linux `PR_SET_NO_NEW_PRIVS` and enforces the given Landlock filesystem
/// allow-list on the calling thread via `landlock_create_ruleset(2)`,
/// `landlock_add_rule(2)`, and `landlock_restrict_self(2)`.
///
/// Degrades gracefully on non-Linux hosts or kernels without Landlock enabled.
pub fn apply_landlock_sandbox(policy: &LandlockPolicy) -> LandlockEnforcementReport {
    #[cfg(target_os = "linux")]
    {
        apply_landlock_sandbox_linux(policy)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = policy;
        LandlockEnforcementReport {
            abi_version: 0,
            no_new_privs: false,
            enforced: false,
            rules_added: 0,
            skipped_paths: 0,
            fallback_reason: Some("not_linux"),
        }
    }
}

#[cfg(target_os = "linux")]
fn apply_landlock_sandbox_linux(policy: &LandlockPolicy) -> LandlockEnforcementReport {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    // Landlock UAPI constants from <linux/landlock.h>.
    const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;

    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    // ABI v2+
    const FS_REFER: u64 = 1 << 13;
    // ABI v3+
    const FS_TRUNCATE: u64 = 1 << 14;
    // ABI v5+
    const FS_IOCTL_DEV: u64 = 1 << 15;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    let abi_version = probe_landlock_abi_version();
    if abi_version == 0 {
        return LandlockEnforcementReport {
            abi_version: 0,
            no_new_privs: false,
            enforced: false,
            rules_added: 0,
            skipped_paths: 0,
            fallback_reason: Some("landlock_unsupported"),
        };
    }

    let mut handled_fs: u64 = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi_version >= 2 {
        handled_fs |= FS_REFER;
    }
    if abi_version >= 3 {
        handled_fs |= FS_TRUNCATE;
    }
    if abi_version >= 5 {
        handled_fs |= FS_IOCTL_DEV;
    }

    let ro_dir_access = (FS_EXECUTE | FS_READ_FILE | FS_READ_DIR) & handled_fs;
    let ro_file_access = (FS_EXECUTE | FS_READ_FILE) & handled_fs;
    let rw_dir_access = handled_fs;
    let rw_file_access = (FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE) & handled_fs;

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
    };
    // SAFETY: `attr` is a valid LandlockRulesetAttr struct matching the kernel ABI.
    let ruleset_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            (&raw const attr).cast::<libc::c_void>(),
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return LandlockEnforcementReport {
            abi_version,
            no_new_privs: false,
            enforced: false,
            rules_added: 0,
            skipped_paths: 0,
            fallback_reason: Some("create_ruleset_failed"),
        };
    }
    let ruleset_fd = ruleset_fd as libc::c_int;

    let mut rules_added = 0usize;
    let mut skipped_paths = 0usize;

    let mut add_path_rule = |path: &std::path::Path, is_rw: bool| {
        let Ok(meta) = std::fs::metadata(path) else {
            skipped_paths += 1;
            return;
        };
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            skipped_paths += 1;
            return;
        };
        // SAFETY: `cpath` is a valid NUL-terminated path.
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            skipped_paths += 1;
            return;
        }
        let allowed_access = match (meta.is_dir(), is_rw) {
            (true, true) => rw_dir_access,
            (true, false) => ro_dir_access,
            (false, true) => rw_file_access,
            (false, false) => ro_file_access,
        };
        let rule = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd: fd,
        };
        // SAFETY: `ruleset_fd` and `rule.parent_fd` are valid open descriptors.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                (&raw const rule).cast::<libc::c_void>(),
                0u32,
            )
        };
        // SAFETY: `fd` was opened above and is owned by this closure.
        unsafe {
            libc::close(fd);
        }
        if rc == 0 {
            rules_added += 1;
        } else {
            skipped_paths += 1;
        }
    };

    for p in &policy.ro_paths {
        add_path_rule(p, false);
    }
    for p in &policy.rw_paths {
        add_path_rule(p, true);
    }

    // Required before landlock_restrict_self(2) for unprivileged processes.
    // SAFETY: Setting PR_SET_NO_NEW_PRIVS is a standard, irrevocable hardening prctl.
    let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 };
    if !no_new_privs {
        // SAFETY: `ruleset_fd` is owned and open.
        unsafe {
            libc::close(ruleset_fd);
        }
        return LandlockEnforcementReport {
            abi_version,
            no_new_privs: false,
            enforced: false,
            rules_added,
            skipped_paths,
            fallback_reason: Some("no_new_privs_failed"),
        };
    }

    // SAFETY: `ruleset_fd` is a valid Landlock ruleset descriptor and flags == 0.
    let restrict_rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) };
    // SAFETY: `ruleset_fd` is owned and open.
    unsafe {
        libc::close(ruleset_fd);
    }

    if restrict_rc == 0 {
        LandlockEnforcementReport {
            abi_version,
            no_new_privs: true,
            enforced: true,
            rules_added,
            skipped_paths,
            fallback_reason: None,
        }
    } else {
        LandlockEnforcementReport {
            abi_version,
            no_new_privs: true,
            enforced: false,
            rules_added,
            skipped_paths,
            fallback_reason: Some("restrict_self_failed"),
        }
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

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_self_sandbox_enforces_fs_isolation_on_linux() {
        if probe_landlock_abi_version() == 0 {
            return;
        }
        let allowed_rw = tempfile::tempdir().expect("allowed_rw tempdir");
        let allowed_ro = tempfile::tempdir().expect("allowed_ro tempdir");
        let forbidden = tempfile::tempdir().expect("forbidden tempdir");

        let ro_file = allowed_ro.path().join("cert.pem");
        std::fs::write(&ro_file, b"public-cert").expect("seed ro file");
        let secret_file = forbidden.path().join("secret.txt");
        std::fs::write(&secret_file, b"do-not-read").expect("seed secret file");

        let policy = LandlockPolicy {
            ro_paths: vec![allowed_ro.path().to_path_buf()],
            rw_paths: vec![allowed_rw.path().to_path_buf()],
        };
        let rw_path = allowed_rw.path().join("wal.log");

        // Landlock restricts only the calling thread, so run enforcement in a dedicated thread
        // to keep the rest of the test harness unrestricted.
        let handle = std::thread::spawn(move || {
            let report = apply_landlock_sandbox(&policy);
            assert!(report.enforced, "expected Landlock enforcement: {report:?}");
            assert!(report.no_new_privs);
            assert_eq!(report.rules_added, 2);

            // Allowed RW directory: write + read must succeed.
            std::fs::write(&rw_path, b"wal-frame-1").expect("write inside allowed rw dir");
            assert_eq!(std::fs::read(&rw_path).expect("read rw"), b"wal-frame-1");

            // Allowed RO directory: read must succeed, write must be denied.
            assert_eq!(std::fs::read(&ro_file).expect("read ro"), b"public-cert");
            let ro_write = std::fs::write(allowed_ro.path().join("mut.txt"), b"x");
            assert_eq!(
                ro_write.expect_err("write to ro dir must fail").kind(),
                io::ErrorKind::PermissionDenied
            );

            // Unlisted directory: read must be denied with EACCES.
            let deny = std::fs::read(&secret_file);
            assert_eq!(
                deny.expect_err("read outside allow-list must fail").kind(),
                io::ErrorKind::PermissionDenied
            );
        });
        handle.join().expect("sandbox thread should not panic");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_defer_accept_listener_roundtrip() {
        let (listener, _) = bind_tuned_tcp_listener_with_options(
            "127.0.0.1:0".parse().expect("addr"),
            TcpListenerTuneOptions {
                enable_reuseport: true,
                defer_accept_secs: Some(3),
                busy_poll_us: Some(50),
                tcp_fastopen_qlen: Some(64),
                ..TcpListenerTuneOptions::default()
            },
        )
        .expect("bind listener");

        use std::os::fd::AsRawFd;
        let mut optval: libc::c_int = 0;
        let mut optlen: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `listener.as_raw_fd()` is an open TCP listener socket.
        let rc = unsafe {
            libc::getsockopt(
                listener.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_DEFER_ACCEPT,
                (&raw mut optval).cast::<libc::c_void>(),
                &raw mut optlen,
            )
        };
        assert_eq!(rc, 0);
        assert!(
            optval > 0,
            "TCP_DEFER_ACCEPT should be active (>0), got {optval}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memfd_create_anonymous_sealed_roundtrip() {
        use std::io::{Read, Seek, SeekFrom, Write};

        let mut f = create_anonymous_memfd("tachyk-test-buf", false).expect("create memfd");
        f.write_all(b"kernel-phase-2").expect("write memfd");
        seal_memfd_size(&f).expect("seal memfd");

        // Growing or shrinking after F_SEAL_GROW | F_SEAL_SHRINK must fail with EPERM.
        let grow = f.set_len(4096);
        assert_eq!(
            grow.expect_err("sealed memfd must reject set_len").kind(),
            io::ErrorKind::PermissionDenied
        );

        f.seek(SeekFrom::Start(0)).expect("seek");
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).expect("read memfd");
        assert_eq!(buf, b"kernel-phase-2");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_fastopen_and_multi_reuseport_listeners_accept_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        assert!(probe_tcp_fastopen_available());
        let opts = TcpListenerTuneOptions {
            enable_reuseport: true,
            defer_accept_secs: None,
            busy_poll_us: None,
            tcp_fastopen_qlen: Some(128),
            send_buf_bytes: Some(256 * 1024),
            recv_buf_bytes: Some(256 * 1024),
        };
        let listeners = bind_multi_reuseport_listeners("127.0.0.1:0".parse().unwrap(), 4, opts)
            .expect("bind 4 reuseport listeners");
        assert_eq!(listeners.len(), 4);
        let addr = listeners[0].local_addr().unwrap();
        for l in &listeners {
            assert_eq!(l.local_addr().unwrap(), addr);
        }

        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::new();
        for listener in listeners {
            let acc = std::sync::Arc::clone(&accepted);
            handles.push(tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    acc.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::spawn(async move {
                        let mut b = [0u8; 4];
                        if stream.read_exact(&mut b).await.is_ok() {
                            let _ = stream.write_all(&b).await;
                        }
                    });
                }
            }));
        }

        let mut clients = Vec::new();
        for _ in 0..32 {
            clients.push(tokio::spawn(async move {
                let mut s = TcpStream::connect(addr).await.expect("connect");
                s.write_all(b"ping").await.expect("write");
                let mut resp = [0u8; 4];
                s.read_exact(&mut resp).await.expect("read");
                assert_eq!(&resp, b"ping");
            }));
        }
        for c in clients {
            c.await.unwrap();
        }
        for h in handles {
            h.abort();
        }
        assert_eq!(accepted.load(std::sync::atomic::Ordering::Relaxed), 32);
    }
}
