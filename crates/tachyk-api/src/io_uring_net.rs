//! Linux `io_uring` network receive reactor with provided buffer rings
//! (`IORING_REGISTER_PBUF_RING`, kernel 5.19+) and multishot receive
//! (`IORING_OP_RECV` + `IORING_RECV_MULTISHOT`, kernel 6.0+).
//!
//! Designed for high-connection-count API servers and watch fan-out:
//! - Idle connections hold zero dedicated receive buffer memory; all sockets share a
//!   page-aligned provided buffer ring registered once per reactor shard.
//! - A single multishot `RecvMulti` SQE stays armed per socket so incoming frames
//!   (binary RPCs, HTTP/1.1 & HTTP/2 requests, HTTP/2 `WINDOW_UPDATE`/`PING` frames,
//!   and Raft peer RPCs) are harvested in batched CQEs without per-read `recv(2)` or
//!   `epoll_wait` `EPOLLIN` wakeups.
//! - Socket writes remain on Tokio's reactor via `AsyncFd::with_interest(..., Interest::WRITABLE)`
//!   for seamless compatibility with `hyper`, `tokio-rustls`, and watch fan-out streams.
//! - Probes the running kernel at startup (sysctl, seccomp, `IORING_REGISTER_PBUF_RING`,
//!   and an end-to-end loopback `RecvMulti` check) and falls back automatically to
//!   standard Tokio/epoll when unsupported.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[cfg(target_os = "linux")]
use bytes::Bytes;
#[cfg(target_os = "linux")]
use io_uring::{IoUring, Probe, cqueue, opcode, types};
#[cfg(target_os = "linux")]
use parking_lot::Mutex;
#[cfg(target_os = "linux")]
use std::collections::{HashMap, VecDeque};
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::ptr::NonNull;
#[cfg(target_os = "linux")]
use std::task::Waker;
#[cfg(target_os = "linux")]
use tokio::io::unix::AsyncFd;

/// CLI / runtime mode for the `io_uring` network receive dataplane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IoUringNetMode {
    /// Probe kernel support at startup and enable if available, otherwise fall back to Tokio/epoll.
    #[default]
    Auto,
    /// Request `io_uring` network receive (still falls back safely if the kernel refuses).
    On,
    /// Disable `io_uring` network receive and use standard Tokio/epoll.
    Off,
}

impl IoUringNetMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for IoUringNetMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IoUringNetMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" | "true" | "1" | "enabled" => Ok(Self::On),
            "off" | "false" | "0" | "disabled" => Ok(Self::Off),
            other => Err(format!(
                "invalid --io-uring-net mode '{other}' (expected auto, on, or off)"
            )),
        }
    }
}

/// Configuration for the `io_uring` network receive reactor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoUringNetConfig {
    /// Submission/completion queue entries per shard (power of two).
    pub ring_entries: u32,
    /// Provided buffer ring slots per shard (power of two, <= 32768).
    pub buf_ring_entries: u16,
    /// Byte size of each provided receive buffer.
    pub buf_size: usize,
    /// Number of dedicated reactor shards.
    pub shards: usize,
    /// Per-connection queued unread bytes above which multishot receive is paused.
    pub high_water_bytes: usize,
    /// Per-connection queued unread bytes at or below which paused receive resumes.
    pub low_water_bytes: usize,
}

impl Default for IoUringNetConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        let shards = cpus.div_ceil(4).clamp(1, 4);
        Self {
            ring_entries: 4096,
            buf_ring_entries: 1024,
            buf_size: 8192,
            shards,
            high_water_bytes: 256 * 1024,
            low_water_bytes: 64 * 1024,
        }
    }
}

/// Result of probing the running kernel for `io_uring` provided buffer rings and multishot receive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoUringNetProbe {
    pub supported: bool,
    pub kernel_version: Option<(u32, u32)>,
    pub sysctl_disabled: Option<u8>,
    pub pbuf_ring_supported: bool,
    pub multishot_recv_supported: bool,
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Global Prometheus metrics (tachyk_io_uring_net_*)
// ---------------------------------------------------------------------------

static NET_ACTIVE_REACTORS: AtomicUsize = AtomicUsize::new(0);
static NET_CONNECTIONS_TOTAL: AtomicU64 = AtomicU64::new(0);
static NET_CONNECTIONS_ACTIVE: AtomicU64 = AtomicU64::new(0);
static NET_FALLBACKS_TOTAL: AtomicU64 = AtomicU64::new(0);
static NET_RECV_CQES_TOTAL: AtomicU64 = AtomicU64::new(0);
static NET_RECV_BYTES_TOTAL: AtomicU64 = AtomicU64::new(0);
static NET_BUF_RECYCLED_TOTAL: AtomicU64 = AtomicU64::new(0);
static NET_ENOBUFS_TOTAL: AtomicU64 = AtomicU64::new(0);
static NET_REARMS_TOTAL: AtomicU64 = AtomicU64::new(0);
static NET_BACKPRESSURE_PAUSES_TOTAL: AtomicU64 = AtomicU64::new(0);
static NET_SUBMIT_CALLS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Snapshot of `tachyk_io_uring_net_*` telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoUringNetMetricsSnapshot {
    pub active: bool,
    pub connections_total: u64,
    pub connections_active: u64,
    pub fallbacks_total: u64,
    pub recv_cqes_total: u64,
    pub recv_bytes_total: u64,
    pub buf_recycled_total: u64,
    pub enobufs_total: u64,
    pub rearms_total: u64,
    pub backpressure_pauses_total: u64,
    pub submit_calls_total: u64,
}

/// Returns a point-in-time snapshot of all `tachyk_io_uring_net_*` counters.
pub fn io_uring_net_metrics() -> IoUringNetMetricsSnapshot {
    IoUringNetMetricsSnapshot {
        active: NET_ACTIVE_REACTORS.load(Ordering::Relaxed) > 0,
        connections_total: NET_CONNECTIONS_TOTAL.load(Ordering::Relaxed),
        connections_active: NET_CONNECTIONS_ACTIVE.load(Ordering::Relaxed),
        fallbacks_total: NET_FALLBACKS_TOTAL.load(Ordering::Relaxed),
        recv_cqes_total: NET_RECV_CQES_TOTAL.load(Ordering::Relaxed),
        recv_bytes_total: NET_RECV_BYTES_TOTAL.load(Ordering::Relaxed),
        buf_recycled_total: NET_BUF_RECYCLED_TOTAL.load(Ordering::Relaxed),
        enobufs_total: NET_ENOBUFS_TOTAL.load(Ordering::Relaxed),
        rearms_total: NET_REARMS_TOTAL.load(Ordering::Relaxed),
        backpressure_pauses_total: NET_BACKPRESSURE_PAUSES_TOTAL.load(Ordering::Relaxed),
        submit_calls_total: NET_SUBMIT_CALLS_TOTAL.load(Ordering::Relaxed),
    }
}

/// Renders Prometheus exposition lines for `tachyk_io_uring_net_*` metrics.
pub fn render_prometheus_metrics() -> String {
    use std::fmt::Write as _;
    let m = io_uring_net_metrics();
    let mut out = String::with_capacity(1400);
    out.push_str("# HELP tachyk_io_uring_net_active Whether the io_uring network receive reactor is active (1=active, 0=tokio/epoll fallback).\n");
    out.push_str("# TYPE tachyk_io_uring_net_active gauge\n");
    let _ = writeln!(out, "tachyk_io_uring_net_active {}", u8::from(m.active));

    out.push_str("# HELP tachyk_io_uring_net_connections_total Cumulative TCP connections attached to io_uring multishot receive.\n");
    out.push_str("# TYPE tachyk_io_uring_net_connections_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_io_uring_net_connections_total {}",
        m.connections_total
    );

    out.push_str("# HELP tachyk_io_uring_net_connections_active Current TCP connections served by io_uring multishot receive.\n");
    out.push_str("# TYPE tachyk_io_uring_net_connections_active gauge\n");
    let _ = writeln!(
        out,
        "tachyk_io_uring_net_connections_active {}",
        m.connections_active
    );

    out.push_str("# HELP tachyk_io_uring_net_fallbacks_total Cumulative startups or connections that fell back to Tokio/epoll.\n");
    out.push_str("# TYPE tachyk_io_uring_net_fallbacks_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_io_uring_net_fallbacks_total {}",
        m.fallbacks_total
    );

    out.push_str("# HELP tachyk_io_uring_net_recv_cqes_total Cumulative io_uring multishot receive CQEs harvested.\n");
    out.push_str("# TYPE tachyk_io_uring_net_recv_cqes_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_io_uring_net_recv_cqes_total {}",
        m.recv_cqes_total
    );

    out.push_str("# HELP tachyk_io_uring_net_recv_bytes_total Cumulative payload bytes received via io_uring provided buffer rings.\n");
    out.push_str("# TYPE tachyk_io_uring_net_recv_bytes_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_io_uring_net_recv_bytes_total {}",
        m.recv_bytes_total
    );

    out.push_str("# HELP tachyk_io_uring_net_buf_recycled_total Cumulative provided buffer ring entries recycled back to the kernel.\n");
    out.push_str("# TYPE tachyk_io_uring_net_buf_recycled_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_io_uring_net_buf_recycled_total {}",
        m.buf_recycled_total
    );

    out.push_str("# HELP tachyk_io_uring_net_enobufs_total Cumulative ENOBUFS events when the provided buffer ring was momentarily exhausted.\n");
    out.push_str("# TYPE tachyk_io_uring_net_enobufs_total counter\n");
    let _ = writeln!(out, "tachyk_io_uring_net_enobufs_total {}", m.enobufs_total);

    out.push_str("# HELP tachyk_io_uring_net_rearms_total Cumulative multishot receive SQE re-arm submissions.\n");
    out.push_str("# TYPE tachyk_io_uring_net_rearms_total counter\n");
    let _ = writeln!(out, "tachyk_io_uring_net_rearms_total {}", m.rearms_total);

    out.push_str("# HELP tachyk_io_uring_net_backpressure_pauses_total Cumulative times per-connection receive paused due to high-water backpressure.\n");
    out.push_str("# TYPE tachyk_io_uring_net_backpressure_pauses_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_io_uring_net_backpressure_pauses_total {}",
        m.backpressure_pauses_total
    );

    out.push_str("# HELP tachyk_io_uring_net_submit_calls_total Cumulative io_uring_enter submit/wait calls issued by the network receive reactor.\n");
    out.push_str("# TYPE tachyk_io_uring_net_submit_calls_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_io_uring_net_submit_calls_total {}",
        m.submit_calls_total
    );
    out
}

// ---------------------------------------------------------------------------
// Runtime kernel probe
// ---------------------------------------------------------------------------

/// Parses a Linux kernel release string (e.g. `"6.12.115+"` -> `Some((6, 12))`).
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_str = parts
        .next()?
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>();
    let minor: u32 = minor_str.parse().ok()?;
    Some((major, minor))
}

/// Probes the running Linux kernel for `io_uring` availability, provided buffer ring
/// registration (`IORING_REGISTER_PBUF_RING`, 5.19+), and end-to-end multishot receive
/// (`IORING_OP_RECV` + `IORING_RECV_MULTISHOT`, 6.0+).
#[cfg(target_os = "linux")]
pub fn probe_io_uring_net() -> IoUringNetProbe {
    let kernel_version = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .and_then(|s| parse_kernel_version(&s));
    let sysctl_disabled = std::fs::read_to_string("/proc/sys/kernel/io_uring_disabled")
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok());

    if sysctl_disabled == Some(2) {
        return IoUringNetProbe {
            supported: false,
            kernel_version,
            sysctl_disabled,
            pbuf_ring_supported: false,
            multishot_recv_supported: false,
            reason: "disabled by sysctl kernel.io_uring_disabled=2".to_string(),
        };
    }

    let mut ring = match IoUring::builder().build(8) {
        Ok(r) => r,
        Err(e) => {
            return IoUringNetProbe {
                supported: false,
                kernel_version,
                sysctl_disabled,
                pbuf_ring_supported: false,
                multishot_recv_supported: false,
                reason: format!("io_uring_setup failed: {e}"),
            };
        }
    };

    let mut probe = Probe::new();
    if let Err(e) = ring.submitter().register_probe(&mut probe) {
        return IoUringNetProbe {
            supported: false,
            kernel_version,
            sysctl_disabled,
            pbuf_ring_supported: false,
            multishot_recv_supported: false,
            reason: format!("IORING_REGISTER_PROBE failed: {e}"),
        };
    }
    if !probe.is_supported(opcode::RecvMulti::CODE) {
        return IoUringNetProbe {
            supported: false,
            kernel_version,
            sysctl_disabled,
            pbuf_ring_supported: false,
            multishot_recv_supported: false,
            reason: "IORING_OP_RECV not supported by kernel".to_string(),
        };
    }

    let mut pbuf = match ProvidedBufRing::new(&ring, 4, 64, 0) {
        Ok(b) => b,
        Err(e) => {
            return IoUringNetProbe {
                supported: false,
                kernel_version,
                sysctl_disabled,
                pbuf_ring_supported: false,
                multishot_recv_supported: false,
                reason: format!("IORING_REGISTER_PBUF_RING failed: {e}"),
            };
        }
    };

    // End-to-end test of RecvMulti + buffer selection on a local socketpair so
    // backported kernels and seccomp filters are verified empirically.
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element i32 array for socketpair(2).
    let sp_rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if sp_rc != 0 {
        pbuf.unregister(&ring);
        return IoUringNetProbe {
            supported: false,
            kernel_version,
            sysctl_disabled,
            pbuf_ring_supported: true,
            multishot_recv_supported: false,
            reason: format!("probe socketpair failed: {}", io::Error::last_os_error()),
        };
    }

    let mut multishot_ok = false;
    let mut reason = String::new();
    let probe_sqe = opcode::RecvMulti::new(types::Fd(fds[0]), 0)
        .build()
        .user_data(1);
    // SAFETY: `fds[0]` remains open until after we cancel/drain the CQE below;
    // `pbuf` remains registered until after all CQEs complete.
    let push_res = unsafe { ring.submission().push(&probe_sqe) };
    if push_res.is_ok() {
        let byte = [0x5Au8; 1];
        // SAFETY: `fds[1]` is a valid connected socket fd and `byte` is a 1-byte buffer.
        let _ = unsafe { libc::send(fds[1], byte.as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
        if ring.submit_and_wait(1).is_ok() {
            let cqe_info = ring
                .completion()
                .next()
                .map(|cqe| (cqe.result(), cqe.flags()));
            if let Some((res, flags)) = cqe_info {
                if res == 1 && cqueue::buffer_select(flags).is_some() {
                    multishot_ok = true;
                } else {
                    reason = format!("RecvMulti probe CQE returned res={res}, flags=0x{flags:x}");
                }
                if cqueue::more(flags) {
                    let cancel = opcode::AsyncCancel::new(1).build().user_data(2);
                    // SAFETY: Cancels our own user_data=1 SQE while fd is still open.
                    let _ = unsafe { ring.submission().push(&cancel) };
                    let _ = ring.submit_and_wait(1);
                    // Drain any cancellation/termination CQEs before closing fds.
                    let _ = ring.submit();
                    for _ in ring.completion() {}
                }
            } else {
                reason = "RecvMulti probe produced no CQE".to_string();
            }
        } else {
            reason = "RecvMulti probe submit_and_wait failed".to_string();
        }
    } else {
        reason = "RecvMulti probe SQ push failed".to_string();
    }

    // SAFETY: All SQEs referencing fds[0] have been cancelled/drained above.
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
    pbuf.unregister(&ring);

    if multishot_ok {
        IoUringNetProbe {
            supported: true,
            kernel_version,
            sysctl_disabled,
            pbuf_ring_supported: true,
            multishot_recv_supported: true,
            reason: "ok".to_string(),
        }
    } else {
        IoUringNetProbe {
            supported: false,
            kernel_version,
            sysctl_disabled,
            pbuf_ring_supported: true,
            multishot_recv_supported: false,
            reason,
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn probe_io_uring_net() -> IoUringNetProbe {
    IoUringNetProbe {
        supported: false,
        kernel_version: None,
        sysctl_disabled: None,
        pbuf_ring_supported: false,
        multishot_recv_supported: false,
        reason: "io_uring network receive is only supported on Linux".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Linux Provided Buffer Ring (IORING_REGISTER_PBUF_RING)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
struct ProvidedBufRing {
    ring_ptr: NonNull<types::BufRingEntry>,
    ring_bytes: usize,
    ring_entries: u16,
    mask: u16,
    tail: u16,
    bgid: u16,
    buf_size: usize,
    slab: Box<[u8]>,
    registered: bool,
}

#[cfg(target_os = "linux")]
impl ProvidedBufRing {
    fn new(ring: &IoUring, ring_entries: u16, buf_size: usize, bgid: u16) -> io::Result<Self> {
        if !ring_entries.is_power_of_two() || ring_entries == 0 || ring_entries > 32768 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buf_ring_entries must be a power of two in 1..=32768",
            ));
        }
        if buf_size == 0 || buf_size > u32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buf_size must be in 1..=u32::MAX",
            ));
        }

        // SAFETY: sysconf(_SC_PAGESIZE) is a pure OS query returning page size or -1.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
        let raw_ring_bytes = (ring_entries as usize)
            .checked_mul(std::mem::size_of::<types::BufRingEntry>())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ring size overflow"))?;
        // Round up to a whole multiple of OS page size and allocate via anonymous mmap so
        // the ring is guaranteed page-aligned and independent of custom global allocators
        // such as mimalloc (which otherwise causes EINVAL in IORING_REGISTER_PBUF_RING).
        let ring_bytes = raw_ring_bytes
            .max(page_size)
            .checked_add(page_size - 1)
            .map(|n| n & !(page_size - 1))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ring size overflow"))?;

        // SAFETY: Anonymous private mmap of non-zero page-multiple length with no fd.
        let raw_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                ring_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw_ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ring_ptr = NonNull::new(raw_ptr.cast::<types::BufRingEntry>())
            .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "pbuf ring mmap failed"))?;

        let slab_len = (ring_entries as usize)
            .checked_mul(buf_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "slab size overflow"))?;
        let slab = vec![0u8; slab_len].into_boxed_slice();

        // SAFETY: `ring_ptr` is mmap page-aligned and valid for `ring_entries` `BufRingEntry`
        // elements, and remains mapped until `unregister` is called before drop.
        if let Err(e) = unsafe {
            ring.submitter().register_buf_ring_with_flags(
                ring_ptr.as_ptr() as u64,
                ring_entries,
                bgid,
                0,
            )
        } {
            // SAFETY: `ring_ptr` was mapped with `ring_bytes` above and registration failed.
            unsafe {
                libc::munmap(ring_ptr.as_ptr().cast::<libc::c_void>(), ring_bytes);
            }
            return Err(e);
        }

        let mut this = Self {
            ring_ptr,
            ring_bytes,
            ring_entries,
            mask: ring_entries - 1,
            tail: 0,
            bgid,
            buf_size,
            slab,
            registered: true,
        };

        for bid in 0..ring_entries {
            this.push_entry(bid);
        }
        this.publish();
        Ok(this)
    }

    #[inline]
    fn push_entry(&mut self, bid: u16) {
        debug_assert!(bid < self.ring_entries);
        let slot = (self.tail & self.mask) as usize;
        let offset = (bid as usize) * self.buf_size;
        let addr = self.slab.as_ptr() as u64 + offset as u64;
        // SAFETY: `slot < self.ring_entries` and `self.ring_ptr` owns `ring_entries`
        // initialized `BufRingEntry` slots; only the reactor thread writes ring entries.
        unsafe {
            let entry = &mut *self.ring_ptr.as_ptr().add(slot);
            entry.set_addr(addr);
            entry.set_len(self.buf_size as u32);
            entry.set_bid(bid);
        }
        self.tail = self.tail.wrapping_add(1);
    }

    #[inline]
    fn publish(&self) {
        // SAFETY: `self.ring_ptr` points to the base of a registered buffer ring and all
        // entries up to `self.tail` were written by `push_entry` above.
        unsafe {
            types::BufRingEntry::publish_tail(self.ring_ptr.as_ptr(), self.tail);
        }
    }

    #[inline]
    fn slice(&self, bid: u16, len: usize) -> Option<&[u8]> {
        if bid >= self.ring_entries || len > self.buf_size {
            return None;
        }
        let start = (bid as usize) * self.buf_size;
        Some(&self.slab[start..start + len])
    }

    fn unregister(&mut self, ring: &IoUring) {
        if self.registered {
            let _ = ring.submitter().unregister_buf_ring(self.bgid);
            self.registered = false;
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ProvidedBufRing {
    fn drop(&mut self) {
        // SAFETY: `self.ring_ptr` was mapped with `self.ring_bytes`. The reactor
        // calls `unregister(&ring)` after cancelling all in-flight SQEs before dropping.
        unsafe {
            libc::munmap(
                self.ring_ptr.as_ptr().cast::<libc::c_void>(),
                self.ring_bytes,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Linux Reactor Thread & UringNetStream
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
const BGID: u16 = 1;
#[cfg(target_os = "linux")]
const UD_EVENTFD: u64 = 0;

#[cfg(target_os = "linux")]
#[inline]
fn ud_recv(conn_id: u64) -> u64 {
    (conn_id << 2) | 0b01
}

#[cfg(target_os = "linux")]
#[inline]
fn ud_cancel(conn_id: u64) -> u64 {
    (conn_id << 2) | 0b10
}

#[cfg(target_os = "linux")]
struct RecvQueue {
    chunks: VecDeque<Bytes>,
    queued_bytes: usize,
    eof: bool,
    error: Option<io::Error>,
    paused: bool,
    waker: Option<Waker>,
}

#[cfg(target_os = "linux")]
struct ConnRecvState {
    inner: Mutex<RecvQueue>,
    high_water_bytes: usize,
    low_water_bytes: usize,
}

#[cfg(target_os = "linux")]
impl ConnRecvState {
    fn new(high_water_bytes: usize, low_water_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(RecvQueue {
                chunks: VecDeque::with_capacity(4),
                queued_bytes: 0,
                eof: false,
                error: None,
                paused: false,
                waker: None,
            }),
            high_water_bytes,
            low_water_bytes,
        }
    }
}

#[cfg(target_os = "linux")]
enum ReactorCmd {
    Register {
        conn_id: u64,
        stream: Arc<std::net::TcpStream>,
        state: Arc<ConnRecvState>,
    },
    Resume {
        conn_id: u64,
    },
    Unregister {
        conn_id: u64,
    },
    Shutdown,
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct ShardHandle {
    cmd_queue: Arc<Mutex<VecDeque<ReactorCmd>>>,
    woken: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    eventfd: Arc<OwnedFd>,
}

#[cfg(target_os = "linux")]
impl ShardHandle {
    fn send_cmd(&self, cmd: ReactorCmd) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        {
            let mut q = self.cmd_queue.lock();
            q.push_back(cmd);
        }
        if !self.woken.swap(true, Ordering::AcqRel) {
            let one = 1u64.to_ne_bytes();
            // SAFETY: `self.eventfd` is an `Arc<OwnedFd>`, so the eventfd stays open
            // for as long as any `ShardHandle` exists (never closed or reused under us).
            let _ =
                unsafe { libc::write(self.eventfd.as_raw_fd(), one.as_ptr().cast(), one.len()) };
        }
    }
}

#[cfg(target_os = "linux")]
struct ConnEntry {
    stream: Arc<std::net::TcpStream>,
    state: Arc<ConnRecvState>,
    recv_armed: bool,
    closing: bool,
}

#[cfg(target_os = "linux")]
fn build_reactor_ring(entries: u32) -> io::Result<IoUring> {
    // Prefer modern single-issuer + coop-taskrun flags (kernel 6.0+) for lower
    // kernel interrupt overhead, falling back to plain IoUring if rejected.
    IoUring::builder()
        .setup_coop_taskrun()
        .setup_single_issuer()
        .build(entries)
        .or_else(|_| IoUring::builder().setup_coop_taskrun().build(entries))
        .or_else(|_| IoUring::builder().build(entries))
}

#[cfg(target_os = "linux")]
#[inline]
fn push_sqe_checked(ring: &mut IoUring, sqe: &io_uring::squeue::Entry) {
    if ring.submission().is_full() {
        NET_SUBMIT_CALLS_TOTAL.fetch_add(1, Ordering::Relaxed);
        let _ = ring.submit();
    }
    // SAFETY: All SQEs pushed by the reactor reference fds kept alive in `conns` (or
    // the reactor-owned `eventfd`/`efd_buf`) until their completion/cancellation CQE arrives.
    if unsafe { ring.submission().push(sqe) }.is_err() {
        NET_SUBMIT_CALLS_TOTAL.fetch_add(1, Ordering::Relaxed);
        let _ = ring.submit();
        let _ = unsafe { ring.submission().push(sqe) };
    }
}

#[cfg(target_os = "linux")]
fn run_shard_loop(
    mut ring: IoUring,
    mut pbuf: ProvidedBufRing,
    eventfd: Arc<OwnedFd>,
    cmd_queue: Arc<Mutex<VecDeque<ReactorCmd>>>,
    woken: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
) {
    let mut conns: HashMap<u64, ConnEntry> = HashMap::new();
    let mut efd_buf = Box::new([0u8; 8]);
    let mut eventfd_armed = false;
    let mut shutting_down = false;
    let mut cqe_scratch: Vec<(u64, i32, u32)> = Vec::with_capacity(256);
    let mut rearm_queue: Vec<u64> = Vec::with_capacity(64);
    let mut cmd_scratch: VecDeque<ReactorCmd> = VecDeque::with_capacity(64);

    loop {
        // 1. Drain pending commands. Clear `woken` before locking so a concurrent
        //    producer pushing right after unlock will write to `eventfd`.
        woken.store(false, Ordering::SeqCst);
        {
            let mut q = cmd_queue.lock();
            std::mem::swap(&mut *q, &mut cmd_scratch);
        }
        while let Some(cmd) = cmd_scratch.pop_front() {
            match cmd {
                ReactorCmd::Register {
                    conn_id,
                    stream,
                    state,
                } => {
                    if shutting_down {
                        continue;
                    }
                    let fd = stream.as_raw_fd();
                    conns.insert(
                        conn_id,
                        ConnEntry {
                            stream,
                            state,
                            recv_armed: true,
                            closing: false,
                        },
                    );
                    let sqe = opcode::RecvMulti::new(types::Fd(fd), BGID)
                        .build()
                        .user_data(ud_recv(conn_id));
                    push_sqe_checked(&mut ring, &sqe);
                }
                ReactorCmd::Resume { conn_id } => {
                    if let Some(entry) = conns.get_mut(&conn_id)
                        && !entry.closing
                        && !entry.recv_armed
                    {
                        entry.recv_armed = true;
                        NET_REARMS_TOTAL.fetch_add(1, Ordering::Relaxed);
                        let sqe = opcode::RecvMulti::new(types::Fd(entry.stream.as_raw_fd()), BGID)
                            .build()
                            .user_data(ud_recv(conn_id));
                        push_sqe_checked(&mut ring, &sqe);
                    }
                }
                ReactorCmd::Unregister { conn_id } => {
                    if let Some(entry) = conns.get_mut(&conn_id) {
                        entry.closing = true;
                        if entry.recv_armed {
                            let cancel = opcode::AsyncCancel::new(ud_recv(conn_id))
                                .build()
                                .user_data(ud_cancel(conn_id));
                            push_sqe_checked(&mut ring, &cancel);
                        } else {
                            conns.remove(&conn_id);
                        }
                    }
                }
                ReactorCmd::Shutdown => {
                    shutting_down = true;
                    let armed_ids: Vec<u64> = conns
                        .iter_mut()
                        .filter_map(|(&id, e)| {
                            e.closing = true;
                            if e.recv_armed { Some(id) } else { None }
                        })
                        .collect();
                    conns.retain(|_, e| e.recv_armed);
                    for id in armed_ids {
                        let cancel = opcode::AsyncCancel::new(ud_recv(id))
                            .build()
                            .user_data(ud_cancel(id));
                        push_sqe_checked(&mut ring, &cancel);
                    }
                }
            }
        }

        if shutting_down && conns.is_empty() {
            // Cancel eventfd read if still armed so no SQEs remain in flight.
            if eventfd_armed {
                let cancel = opcode::AsyncCancel::new(UD_EVENTFD)
                    .build()
                    .user_data(UD_EVENTFD);
                push_sqe_checked(&mut ring, &cancel);
                let _ = ring.submit_and_wait(1);
                for _ in ring.completion() {}
            }
            break;
        }

        // 2. Keep eventfd read armed so new commands wake submit_and_wait(1).
        if !eventfd_armed && !shutting_down {
            let efd_sqe =
                opcode::Read::new(types::Fd(eventfd.as_raw_fd()), efd_buf.as_mut_ptr(), 8)
                    .build()
                    .user_data(UD_EVENTFD);
            push_sqe_checked(&mut ring, &efd_sqe);
            eventfd_armed = true;
        }

        // 3. Submit pending SQEs and wait for at least one CQE.
        NET_SUBMIT_CALLS_TOTAL.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = ring.submit_and_wait(1) {
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Brief backoff on transient kernel error.
            std::thread::yield_now();
            continue;
        }

        // 4. Harvest all ready CQEs into scratch buffer.
        cqe_scratch.clear();
        for cqe in ring.completion() {
            cqe_scratch.push((cqe.user_data(), cqe.result(), cqe.flags()));
        }

        let mut recycled_count = 0u64;
        let mut recv_cqes = 0u64;
        let mut recv_bytes = 0u64;
        rearm_queue.clear();
        let mut pending_wakers = Vec::new();

        for &(ud, res, flags) in &cqe_scratch {
            if ud == UD_EVENTFD {
                eventfd_armed = false;
                continue;
            }
            let kind = ud & 0b11;
            let conn_id = ud >> 2;
            if kind == 0b10 {
                // AsyncCancel completion; actual RecvMulti CQE handles conn cleanup.
                continue;
            }
            if kind != 0b01 {
                continue;
            }

            recv_cqes += 1;
            let has_more = cqueue::more(flags);
            let bid = cqueue::buffer_select(flags);

            let mut remove_conn = false;
            if let Some(entry) = conns.get_mut(&conn_id) {
                if !has_more {
                    entry.recv_armed = false;
                }

                if res > 0 {
                    let n = res as usize;
                    recv_bytes += n as u64;
                    let chunk = bid
                        .and_then(|b| pbuf.slice(b, n))
                        .map(Bytes::copy_from_slice);
                    if let Some(b) = bid {
                        pbuf.push_entry(b);
                        recycled_count += 1;
                    }

                    if let Some(bytes) = chunk {
                        let (should_pause, waker) = {
                            let mut q = entry.state.inner.lock();
                            q.queued_bytes = q.queued_bytes.saturating_add(bytes.len());
                            q.chunks.push_back(bytes);
                            let pause = !q.paused && q.queued_bytes >= entry.state.high_water_bytes;
                            if pause {
                                q.paused = true;
                            }
                            (pause, q.waker.take())
                        };
                        if let Some(w) = waker {
                            pending_wakers.push(w);
                        }
                        if should_pause {
                            NET_BACKPRESSURE_PAUSES_TOTAL.fetch_add(1, Ordering::Relaxed);
                            if has_more && !entry.closing {
                                let cancel = opcode::AsyncCancel::new(ud_recv(conn_id))
                                    .build()
                                    .user_data(ud_cancel(conn_id));
                                push_sqe_checked(&mut ring, &cancel);
                            }
                        } else if !has_more && !entry.closing {
                            rearm_queue.push(conn_id);
                        }
                    } else if !has_more && !entry.closing {
                        rearm_queue.push(conn_id);
                    }
                } else if res == 0 {
                    if let Some(b) = bid {
                        pbuf.push_entry(b);
                        recycled_count += 1;
                    }
                    let waker = {
                        let mut q = entry.state.inner.lock();
                        q.eof = true;
                        q.waker.take()
                    };
                    if let Some(w) = waker {
                        pending_wakers.push(w);
                    }
                    if entry.closing && !entry.recv_armed {
                        remove_conn = true;
                    }
                } else {
                    if let Some(b) = bid {
                        pbuf.push_entry(b);
                        recycled_count += 1;
                    }
                    let errno = -res;
                    if errno == libc::ENOBUFS {
                        NET_ENOBUFS_TOTAL.fetch_add(1, Ordering::Relaxed);
                        if !entry.closing && !entry.recv_armed {
                            let paused = entry.state.inner.lock().paused;
                            if !paused {
                                rearm_queue.push(conn_id);
                            }
                        }
                    } else if errno == libc::ECANCELED {
                        if entry.closing && !entry.recv_armed {
                            remove_conn = true;
                        }
                    } else if errno == libc::EAGAIN || errno == libc::EINTR {
                        if !entry.closing && !entry.recv_armed {
                            let paused = entry.state.inner.lock().paused;
                            if !paused {
                                rearm_queue.push(conn_id);
                            }
                        }
                    } else {
                        let waker = {
                            let mut q = entry.state.inner.lock();
                            if q.error.is_none() {
                                q.error = Some(io::Error::from_raw_os_error(errno));
                            }
                            q.waker.take()
                        };
                        if let Some(w) = waker {
                            pending_wakers.push(w);
                        }
                        if entry.closing && !entry.recv_armed {
                            remove_conn = true;
                        }
                    }
                }
            } else if let Some(b) = bid {
                pbuf.push_entry(b);
                recycled_count += 1;
            }

            if remove_conn {
                conns.remove(&conn_id);
            }
        }

        // 5. Publish all recycled buffers in a single atomic release store before re-arming.
        if recycled_count > 0 {
            pbuf.publish();
            NET_BUF_RECYCLED_TOTAL.fetch_add(recycled_count, Ordering::Relaxed);
        }
        if recv_cqes > 0 {
            NET_RECV_CQES_TOTAL.fetch_add(recv_cqes, Ordering::Relaxed);
        }
        if recv_bytes > 0 {
            NET_RECV_BYTES_TOTAL.fetch_add(recv_bytes, Ordering::Relaxed);
        }

        // Wake readers only after the metrics for this batch are visible.
        for waker in pending_wakers {
            waker.wake();
        }

        for conn_id in rearm_queue.drain(..) {
            if let Some(entry) = conns.get_mut(&conn_id)
                && !entry.closing
                && !entry.recv_armed
            {
                entry.recv_armed = true;
                NET_REARMS_TOTAL.fetch_add(1, Ordering::Relaxed);
                let sqe = opcode::RecvMulti::new(types::Fd(entry.stream.as_raw_fd()), BGID)
                    .build()
                    .user_data(ud_recv(conn_id));
                push_sqe_checked(&mut ring, &sqe);
            }
        }
    }

    closed.store(true, Ordering::Release);
    pbuf.unregister(&ring);
    // `eventfd` is an `Arc<OwnedFd>` and closes automatically only after both this
    // thread and every `ShardHandle` have dropped.
}

/// TCP stream whose reads are served by an `io_uring` multishot receive reactor with
/// provided buffer rings and whose writes use Tokio's `AsyncFd(Interest::WRITABLE)`.
#[cfg(target_os = "linux")]
pub struct UringNetStream {
    write_fd: AsyncFd<Arc<std::net::TcpStream>>,
    recv_state: Arc<ConnRecvState>,
    pending_chunk: Bytes,
    shard: ShardHandle,
    conn_id: u64,
}

#[cfg(target_os = "linux")]
impl UringNetStream {
    /// Re-arms `TCP_QUICKACK` on the underlying socket.
    #[inline]
    pub fn rearm_quickack(&self) {
        let fd = self.write_fd.get_ref().as_raw_fd();
        let one: libc::c_int = 1;
        // SAFETY: `fd` is a valid TCP socket fd owned by `self.write_fd`.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&raw const one).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for UringNetStream {
    fn drop(&mut self) {
        NET_CONNECTIONS_ACTIVE.fetch_sub(1, Ordering::Relaxed);
        self.shard.send_cmd(ReactorCmd::Unregister {
            conn_id: self.conn_id,
        });
    }
}

#[cfg(target_os = "linux")]
impl AsyncRead for UringNetStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !this.pending_chunk.is_empty() {
            let take = this.pending_chunk.len().min(buf.remaining());
            let head = this.pending_chunk.split_to(take);
            buf.put_slice(&head);
            return Poll::Ready(Ok(()));
        }

        let mut should_resume = false;
        let result = {
            let mut q = this.recv_state.inner.lock();
            if let Some(mut chunk) = q.chunks.pop_front() {
                q.queued_bytes = q.queued_bytes.saturating_sub(chunk.len());
                if q.paused && q.queued_bytes <= this.recv_state.low_water_bytes {
                    q.paused = false;
                    should_resume = true;
                }
                let take = chunk.len().min(buf.remaining());
                let head = chunk.split_to(take);
                buf.put_slice(&head);
                if !chunk.is_empty() {
                    this.pending_chunk = chunk;
                }
                Poll::Ready(Ok(()))
            } else if let Some(err) = q.error.take() {
                Poll::Ready(Err(err))
            } else if q.eof {
                Poll::Ready(Ok(()))
            } else {
                q.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };

        if should_resume {
            this.shard.send_cmd(ReactorCmd::Resume {
                conn_id: this.conn_id,
            });
        }
        result
    }
}

#[cfg(target_os = "linux")]
impl AsyncWrite for UringNetStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let mut guard = match self.write_fd.poll_write_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            let fd = self.write_fd.get_ref().as_raw_fd();
            let res = guard.try_io(|_| {
                // SAFETY: `fd` is a valid non-blocking TCP socket owned by `self.write_fd`
                // and `buf` is a valid readable slice for the duration of the syscall.
                let n = unsafe {
                    libc::send(
                        fd,
                        buf.as_ptr().cast::<libc::c_void>(),
                        buf.len(),
                        libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match res {
                Ok(Ok(n)) => return Poll::Ready(Ok(n)),
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.write_fd.get_ref().shutdown(std::net::Shutdown::Write) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Poll::Ready(Ok(())),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

// ---------------------------------------------------------------------------
// Sharded Reactor Pool & NetStream Wrapper
// ---------------------------------------------------------------------------

/// Multi-shard `io_uring` network receive reactor shared by the API server,
/// K8s HTTP/2 compatibility shim, and Raft peer RPC listener.
pub struct IoUringNetReactor {
    probe: IoUringNetProbe,
    stopped: AtomicBool,
    #[cfg(target_os = "linux")]
    config: IoUringNetConfig,
    #[cfg(target_os = "linux")]
    shards: Vec<ShardHandle>,
    #[cfg(target_os = "linux")]
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    #[cfg(target_os = "linux")]
    next_conn_id: AtomicU64,
}

impl IoUringNetReactor {
    /// Starts the `io_uring` network receive reactor according to `mode`.
    /// Returns `Ok((Some(reactor), probe))` when active, or `Ok((None, probe))` when
    /// disabled or automatically fallen back to Tokio/epoll.
    pub fn start(
        mode: IoUringNetMode,
        config: IoUringNetConfig,
    ) -> (Option<Arc<Self>>, IoUringNetProbe) {
        if mode == IoUringNetMode::Off {
            return (
                None,
                IoUringNetProbe {
                    supported: false,
                    kernel_version: None,
                    sysctl_disabled: None,
                    pbuf_ring_supported: false,
                    multishot_recv_supported: false,
                    reason: "disabled by --io-uring-net=off".to_string(),
                },
            );
        }

        let probe = probe_io_uring_net();
        if !probe.supported {
            NET_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
            return (None, probe);
        }

        #[cfg(target_os = "linux")]
        {
            let shard_count = config.shards.max(1);
            let mut shards: Vec<ShardHandle> = Vec::with_capacity(shard_count);
            let mut threads: Vec<std::thread::JoinHandle<()>> = Vec::with_capacity(shard_count);

            for idx in 0..shard_count {
                // SAFETY: eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) has no pointer arguments.
                let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
                if efd < 0 {
                    NET_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
                    for s in &shards {
                        s.send_cmd(ReactorCmd::Shutdown);
                    }
                    for t in threads {
                        let _ = t.join();
                    }
                    return (
                        None,
                        IoUringNetProbe {
                            supported: false,
                            reason: format!("eventfd failed: {}", io::Error::last_os_error()),
                            ..probe
                        },
                    );
                }

                // SAFETY: `efd` was just created by `libc::eventfd` above and is uniquely owned here.
                let eventfd = Arc::new(unsafe { OwnedFd::from_raw_fd(efd) });
                let cmd_queue = Arc::new(Mutex::new(VecDeque::with_capacity(64)));
                let woken = Arc::new(AtomicBool::new(false));
                let closed = Arc::new(AtomicBool::new(false));
                let handle = ShardHandle {
                    cmd_queue: Arc::clone(&cmd_queue),
                    woken: Arc::clone(&woken),
                    closed: Arc::clone(&closed),
                    eventfd: Arc::clone(&eventfd),
                };

                let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
                let ring_entries = config.ring_entries;
                let buf_ring_entries = config.buf_ring_entries;
                let buf_size = config.buf_size;

                let spawn_res = std::thread::Builder::new()
                    .name(format!("tachyk-uring-net-{idx}"))
                    .spawn(move || {
                        let ring = match build_reactor_ring(ring_entries) {
                            Ok(r) => r,
                            Err(e) => {
                                closed.store(true, Ordering::Release);
                                let _ = ready_tx.send(Err(e));
                                return;
                            }
                        };
                        let pbuf =
                            match ProvidedBufRing::new(&ring, buf_ring_entries, buf_size, BGID) {
                                Ok(b) => b,
                                Err(e) => {
                                    closed.store(true, Ordering::Release);
                                    let _ = ready_tx.send(Err(e));
                                    return;
                                }
                            };
                        let _ = ready_tx.send(Ok(()));
                        run_shard_loop(ring, pbuf, eventfd, cmd_queue, woken, closed);
                    });

                match spawn_res {
                    Ok(jh) => match ready_rx.recv() {
                        Ok(Ok(())) => {
                            shards.push(handle);
                            threads.push(jh);
                        }
                        Ok(Err(e)) => {
                            let _ = jh.join();
                            NET_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
                            for s in &shards {
                                s.send_cmd(ReactorCmd::Shutdown);
                            }
                            for t in threads {
                                let _ = t.join();
                            }
                            return (
                                None,
                                IoUringNetProbe {
                                    supported: false,
                                    reason: format!("reactor shard {idx} init failed: {e}"),
                                    ..probe
                                },
                            );
                        }
                        Err(_) => {
                            let _ = jh.join();
                            NET_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
                            for s in &shards {
                                s.send_cmd(ReactorCmd::Shutdown);
                            }
                            for t in threads {
                                let _ = t.join();
                            }
                            return (
                                None,
                                IoUringNetProbe {
                                    supported: false,
                                    reason: format!("reactor shard {idx} exited during init"),
                                    ..probe
                                },
                            );
                        }
                    },
                    Err(e) => {
                        NET_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
                        for s in &shards {
                            s.send_cmd(ReactorCmd::Shutdown);
                        }
                        for t in threads {
                            let _ = t.join();
                        }
                        return (
                            None,
                            IoUringNetProbe {
                                supported: false,
                                reason: format!("reactor shard thread spawn failed: {e}"),
                                ..probe
                            },
                        );
                    }
                }
            }

            NET_ACTIVE_REACTORS.fetch_add(1, Ordering::Relaxed);
            (
                Some(Arc::new(Self {
                    probe: probe.clone(),
                    stopped: AtomicBool::new(false),
                    config,
                    shards,
                    threads: Mutex::new(threads),
                    next_conn_id: AtomicU64::new(1),
                })),
                probe,
            )
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            NET_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
            (None, probe)
        }
    }

    pub fn probe(&self) -> &IoUringNetProbe {
        &self.probe
    }

    /// Attaches an accepted Tokio `TcpStream` to this `io_uring` receive reactor.
    /// Falls back transparently to `NetStream::Tokio` if conversion fails.
    pub fn wrap_tcp_stream(&self, stream: TcpStream) -> NetStream {
        #[cfg(target_os = "linux")]
        {
            let std_stream = match stream.into_std() {
                Ok(s) => s,
                Err(_) => {
                    NET_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
                    // Cannot recover the original stream if into_std failed; this only
                    // happens if the runtime is shutting down.
                    unreachable!("tokio TcpStream::into_std failed on active connection")
                }
            };
            if std_stream.set_nonblocking(true).is_err() {
                NET_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
                if let Ok(ts) = TcpStream::from_std(std_stream) {
                    return NetStream::Tokio(ts);
                }
                unreachable!("failed to restore TcpStream after set_nonblocking error")
            }

            let shared = Arc::new(std_stream);
            // SAFETY: `AsyncFd` owns an `Arc<std::net::TcpStream>` clone, so the socket fd
            // remains open for the entire lifetime of the registration.
            let write_fd = match unsafe {
                AsyncFd::register_with_interest(Arc::clone(&shared), tokio::io::Interest::WRITABLE)
            } {
                Ok(afd) => afd,
                Err(_) => {
                    NET_FALLBACKS_TOTAL.fetch_add(1, Ordering::Relaxed);
                    if let Ok(raw) = Arc::try_unwrap(shared)
                        && let Ok(ts) = TcpStream::from_std(raw)
                    {
                        return NetStream::Tokio(ts);
                    }
                    unreachable!("failed to restore TcpStream after AsyncFd error")
                }
            };

            let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
            let shard_idx = (conn_id as usize) % self.shards.len();
            let shard = self.shards[shard_idx].clone();
            let recv_state = Arc::new(ConnRecvState::new(
                self.config.high_water_bytes,
                self.config.low_water_bytes,
            ));

            NET_CONNECTIONS_TOTAL.fetch_add(1, Ordering::Relaxed);
            NET_CONNECTIONS_ACTIVE.fetch_add(1, Ordering::Relaxed);

            shard.send_cmd(ReactorCmd::Register {
                conn_id,
                stream: shared,
                state: Arc::clone(&recv_state),
            });

            NetStream::Uring(UringNetStream {
                write_fd,
                recv_state,
                pending_chunk: Bytes::new(),
                shard,
                conn_id,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            NetStream::Tokio(stream)
        }
    }

    /// Gracefully stops all reactor shards and unregisters provided buffer rings.
    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        NET_ACTIVE_REACTORS.fetch_sub(1, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        {
            for shard in &self.shards {
                shard.send_cmd(ReactorCmd::Shutdown);
            }
            let handles: Vec<_> = {
                let mut guard = self.threads.lock();
                std::mem::take(&mut *guard)
            };
            for h in handles {
                let _ = h.join();
            }
        }
    }
}

impl Drop for IoUringNetReactor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Unified TCP stream type used across `tachyk-api`, `tachyk-compat`, and `tachyk-raft`.
pub enum NetStream {
    Tokio(TcpStream),
    #[cfg(target_os = "linux")]
    Uring(UringNetStream),
}

impl NetStream {
    /// Re-arms `TCP_QUICKACK` on the underlying socket.
    #[inline]
    pub fn rearm_quickack(&self) {
        match self {
            Self::Tokio(s) => crate::kernel_tune::set_tcp_quickack(s),
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.rearm_quickack(),
        }
    }

    /// Returns `true` if this stream is backed by the `io_uring` receive reactor.
    #[inline]
    pub fn is_io_uring(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(self, Self::Uring(_))
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

/// Wraps a `TcpStream` with the optional `IoUringNetReactor`, falling back to `NetStream::Tokio`.
#[inline]
pub fn wrap_optional_tcp_stream(
    reactor: Option<&IoUringNetReactor>,
    stream: TcpStream,
) -> NetStream {
    match reactor {
        Some(r) => r.wrap_tcp_stream(stream),
        None => NetStream::Tokio(stream),
    }
}

impl AsyncRead for NetStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tokio(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(target_os = "linux")]
            Self::Uring(u) => Pin::new(u).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for NetStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tokio(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(target_os = "linux")]
            Self::Uring(u) => Pin::new(u).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tokio(s) => Pin::new(s).poll_flush(cx),
            #[cfg(target_os = "linux")]
            Self::Uring(u) => Pin::new(u).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tokio(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(target_os = "linux")]
            Self::Uring(u) => Pin::new(u).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn mode_parse_and_display_roundtrip() {
        assert_eq!(
            "auto".parse::<IoUringNetMode>().unwrap(),
            IoUringNetMode::Auto
        );
        assert_eq!("on".parse::<IoUringNetMode>().unwrap(), IoUringNetMode::On);
        assert_eq!(
            "off".parse::<IoUringNetMode>().unwrap(),
            IoUringNetMode::Off
        );
        assert!("bogus".parse::<IoUringNetMode>().is_err());
        assert_eq!(IoUringNetMode::Auto.to_string(), "auto");
    }

    #[test]
    fn parse_kernel_version_handles_suffixes() {
        assert_eq!(parse_kernel_version("6.12.115+"), Some((6, 12)));
        assert_eq!(parse_kernel_version("5.19.0-42-generic"), Some((5, 19)));
        assert_eq!(parse_kernel_version("6.8-rc1"), Some((6, 8)));
        assert_eq!(parse_kernel_version("invalid"), None);
    }

    #[test]
    fn off_mode_never_starts_reactor() {
        let (reactor, probe) =
            IoUringNetReactor::start(IoUringNetMode::Off, IoUringNetConfig::default());
        assert!(reactor.is_none());
        assert!(!probe.supported);
    }

    #[test]
    fn prometheus_metrics_render_all_counters() {
        let prom = render_prometheus_metrics();
        for name in [
            "tachyk_io_uring_net_active",
            "tachyk_io_uring_net_connections_total",
            "tachyk_io_uring_net_connections_active",
            "tachyk_io_uring_net_fallbacks_total",
            "tachyk_io_uring_net_recv_cqes_total",
            "tachyk_io_uring_net_recv_bytes_total",
            "tachyk_io_uring_net_buf_recycled_total",
            "tachyk_io_uring_net_enobufs_total",
            "tachyk_io_uring_net_rearms_total",
            "tachyk_io_uring_net_backpressure_pauses_total",
            "tachyk_io_uring_net_submit_calls_total",
        ] {
            assert!(prom.contains(name), "missing metric {name}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_probe_and_large_payload_buffer_recycling() {
        let probe = probe_io_uring_net();
        if !probe.supported {
            eprintln!("skipping live io_uring_net test: {}", probe.reason);
            return;
        }
        assert!(probe.pbuf_ring_supported);
        assert!(probe.multishot_recv_supported);

        // Deliberately tiny provided buffer ring (16 * 1 KiB = 16 KiB) and send 256 KiB
        // to prove buffer recycling + multishot re-arming with zero data loss.
        let cfg = IoUringNetConfig {
            ring_entries: 128,
            buf_ring_entries: 16,
            buf_size: 1024,
            shards: 1,
            high_water_bytes: 32 * 1024,
            low_water_bytes: 8 * 1024,
        };
        let (reactor, _) = IoUringNetReactor::start(IoUringNetMode::On, cfg);
        let reactor = reactor.expect("reactor should start when probe succeeded");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let r_srv = Arc::clone(&reactor);
        let srv = tokio::spawn(async move {
            let (raw, _) = listener.accept().await.unwrap();
            let mut stream = r_srv.wrap_tcp_stream(raw);
            assert!(stream.is_io_uring());
            let mut received = Vec::with_capacity(256 * 1024);
            stream.read_to_end(&mut received).await.unwrap();
            received
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();

        let received = srv.await.unwrap();
        assert_eq!(received, expected);

        let snap = io_uring_net_metrics();
        assert!(snap.recv_bytes_total >= payload.len() as u64);
        assert!(snap.buf_recycled_total >= 16);
        assert!(snap.recv_cqes_total >= 16);

        reactor.shutdown();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_backpressure_pause_and_resume_preserves_order() {
        let probe = probe_io_uring_net();
        if !probe.supported {
            return;
        }
        let cfg = IoUringNetConfig {
            ring_entries: 128,
            buf_ring_entries: 32,
            buf_size: 2048,
            shards: 1,
            high_water_bytes: 8 * 1024,
            low_water_bytes: 2 * 1024,
        };
        let (reactor, _) = IoUringNetReactor::start(IoUringNetMode::On, cfg);
        let reactor = reactor.expect("reactor start");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let before_pauses = io_uring_net_metrics().backpressure_pauses_total;
        let total_len = 64 * 1024;
        let payload: Vec<u8> = (0..total_len).map(|i| ((i * 7) % 253) as u8).collect();
        let expected = payload.clone();

        let r_srv = Arc::clone(&reactor);
        let srv = tokio::spawn(async move {
            let (raw, _) = listener.accept().await.unwrap();
            let mut stream = r_srv.wrap_tcp_stream(raw);
            // Delay reading briefly so the reactor hits high_water_bytes and pauses.
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            let mut got = Vec::with_capacity(total_len);
            stream.read_to_end(&mut got).await.unwrap();
            got
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();

        let got = srv.await.unwrap();
        assert_eq!(got, expected);
        assert!(
            io_uring_net_metrics().backpressure_pauses_total > before_pauses,
            "expected backpressure pause counter to increment"
        );

        reactor.shutdown();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_concurrent_fanout_100_connections() {
        let probe = probe_io_uring_net();
        if !probe.supported {
            return;
        }
        let cfg = IoUringNetConfig {
            ring_entries: 512,
            buf_ring_entries: 64,
            buf_size: 4096,
            shards: 2,
            high_water_bytes: 64 * 1024,
            low_water_bytes: 16 * 1024,
        };
        let (reactor, _) = IoUringNetReactor::start(IoUringNetMode::On, cfg);
        let reactor = reactor.expect("reactor start");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        const CONNS: usize = 100;
        let r_srv = Arc::clone(&reactor);
        let accept_task = tokio::spawn(async move {
            let mut handlers = Vec::with_capacity(CONNS);
            for _ in 0..CONNS {
                let (raw, _) = listener.accept().await.unwrap();
                let mut stream = r_srv.wrap_tcp_stream(raw);
                handlers.push(tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let n = stream.read(&mut buf).await.unwrap();
                    stream.write_all(&buf[..n]).await.unwrap();
                    stream.shutdown().await.unwrap();
                }));
            }
            for h in handlers {
                h.await.unwrap();
            }
        });

        let mut clients = Vec::with_capacity(CONNS);
        for i in 0..CONNS {
            clients.push(tokio::spawn(async move {
                let mut c = TcpStream::connect(addr).await.unwrap();
                let msg = format!("watch-client-{i:04}");
                c.write_all(msg.as_bytes()).await.unwrap();
                let mut resp = Vec::new();
                c.read_to_end(&mut resp).await.unwrap();
                assert_eq!(resp, msg.as_bytes());
            }));
        }
        for c in clients {
            c.await.unwrap();
        }
        accept_task.await.unwrap();
        reactor.shutdown();
    }
}
