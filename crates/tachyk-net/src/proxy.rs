use crate::model::AlignedAtomicUsize;
use crate::probe::probe_splice_available;
use crate::registry::EndpointRegistry;
use crate::sockmap::{SockKey, SockmapDataplane};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tachyk_api::kernel_tune;
use tokio::net::{TcpListener, TcpStream};

static PROXY_SPLICE_BYTES: AtomicU64 = AtomicU64::new(0);
static PROXY_USERSPACE_BYTES: AtomicU64 = AtomicU64::new(0);
static SPLICE_SUPPORTED: OnceLock<bool> = OnceLock::new();

/// Low-cardinality cumulative forwarding counters for `tachyk_proxy_forward_bytes_total`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyForwardMetrics {
    pub splice_bytes_total: u64,
    pub userspace_bytes_total: u64,
}

/// Returns a snapshot of cumulative L4 proxy forwarded bytes by forwarding mode.
pub fn proxy_forward_metrics() -> ProxyForwardMetrics {
    ProxyForwardMetrics {
        splice_bytes_total: PROXY_SPLICE_BYTES.load(Ordering::Relaxed),
        userspace_bytes_total: PROXY_USERSPACE_BYTES.load(Ordering::Relaxed),
    }
}

struct ActiveConnGuard(Arc<AlignedAtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1);
    }
}

pub struct L4ProxyServer {
    listeners: Vec<TcpListener>,
    local_addr: SocketAddr,
    registry: Arc<EndpointRegistry>,
    target_service: Option<(String, String)>,
    sockmap: Option<Arc<SockmapDataplane>>,
}

impl L4ProxyServer {
    /// Binds a multi-listener `SO_REUSEPORT` L4 TCP proxy.
    /// If `target_service` is `Some((ns, name))`, routes all traffic to that service's healthy
    /// endpoints; otherwise routes by listening port or first registered service.
    pub fn bind(
        addr: SocketAddr,
        registry: Arc<EndpointRegistry>,
        target_service: Option<(String, String)>,
    ) -> io::Result<Self> {
        Self::bind_with_sockmap(addr, registry, target_service, None)
    }

    /// Binds a multi-listener `SO_REUSEPORT` L4 TCP proxy with an optional opt-in
    /// `SockmapDataplane` (eBPF `SOCKHASH`/`SK_MSG`, falling back to `splice(2)`/userspace).
    pub fn bind_with_sockmap(
        addr: SocketAddr,
        registry: Arc<EndpointRegistry>,
        target_service: Option<(String, String)>,
        sockmap: Option<Arc<SockmapDataplane>>,
    ) -> io::Result<Self> {
        let (first, rp) = kernel_tune::bind_tuned_tcp_listener(addr, true)?;
        let bound = first.local_addr()?;
        let mut listeners = vec![first];
        if rp && addr.port() != 0 {
            let count = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1)
                .clamp(2, 4);
            for _ in 1..count {
                if let Ok((extra, _)) = kernel_tune::bind_tuned_tcp_listener(bound, true) {
                    listeners.push(extra);
                }
            }
        }
        Ok(Self {
            listeners,
            local_addr: bound,
            registry,
            target_service,
            sockmap,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()>,
    {
        let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
        let listen_port = self.local_addr.port();
        let target_svc = Arc::new(self.target_service);
        let mut accept_tasks = Vec::with_capacity(self.listeners.len());

        for listener in self.listeners {
            let reg = Arc::clone(&self.registry);
            let target = Arc::clone(&target_svc);
            let sockmap = self.sockmap.clone();
            let mut stop_rx = stop_tx.subscribe();
            let conn_stop_tx = stop_tx.clone();
            accept_tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.recv() => break,
                        res = listener.accept() => {
                            if let Ok((inbound, _)) = res {
                                kernel_tune::tune_tcp_stream(&inbound);
                                let r = Arc::clone(&reg);
                                let t = Arc::clone(&target);
                                let sm = sockmap.clone();
                                let mut c_stop = conn_stop_tx.subscribe();
                                tokio::spawn(async move {
                                    tokio::select! {
                                        biased;
                                        _ = c_stop.recv() => {}
                                        () = proxy_connection(inbound, r, t, listen_port, sm) => {}
                                    }
                                });
                            }
                        }
                    }
                }
            }));
        }

        shutdown.await;
        let _ = stop_tx.send(());
        for t in accept_tasks {
            let _ = t.await;
        }
        Ok(())
    }
}

/// Bidirectionally forwards TCP streams using Linux `splice(2)` zero-copy pipes when
/// available, automatically falling back to `tokio::io::copy_bidirectional` on non-Linux
/// platforms or when `splice(2)` is rejected with `EINVAL`/`ENOSYS`/`EPERM`.
pub async fn forward_bidirectional(
    inbound: &mut TcpStream,
    outbound: &mut TcpStream,
) -> io::Result<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        if *SPLICE_SUPPORTED.get_or_init(probe_splice_available) {
            match forward_bidirectional_splice(inbound, outbound).await {
                Ok(counts) => return Ok(counts),
                Err(e) if is_splice_unsupported(&e) => {}
                Err(e) => return Err(e),
            }
        }
    }
    forward_bidirectional_userspace(inbound, outbound).await
}

/// Bidirectionally forwards TCP streams via userspace `tokio::io::copy_bidirectional`,
/// recording transferred bytes under `mode="userspace"`.
pub async fn forward_bidirectional_userspace(
    inbound: &mut TcpStream,
    outbound: &mut TcpStream,
) -> io::Result<(u64, u64)> {
    let (a_to_b, b_to_a) = tokio::io::copy_bidirectional(inbound, outbound).await?;
    PROXY_USERSPACE_BYTES.fetch_add(a_to_b.saturating_add(b_to_a), Ordering::Relaxed);
    Ok((a_to_b, b_to_a))
}

#[cfg(target_os = "linux")]
fn is_splice_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EPERM)
    )
}

/// Bidirectionally forwards TCP streams on Linux using non-blocking kernel pipes and
/// `splice(2)` integrated with Tokio's reactor (`readable`/`writable` + `try_io`).
#[cfg(target_os = "linux")]
pub async fn forward_bidirectional_splice(
    inbound: &mut TcpStream,
    outbound: &mut TcpStream,
) -> io::Result<(u64, u64)> {
    let (res_ab, res_ba) = tokio::join!(
        splice_one_way(inbound, outbound),
        splice_one_way(outbound, inbound),
    );
    match (res_ab, res_ba) {
        (Ok(ab), Ok(ba)) => Ok((ab, ba)),
        (Err(e), Ok(ba)) if is_benign_half_close(&e) => Ok((0, ba)),
        (Ok(ab), Err(e)) if is_benign_half_close(&e) => Ok((ab, 0)),
        (Err(e), _) => Err(e),
        (_, Err(e)) => Err(e),
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn forward_bidirectional_splice(
    inbound: &mut TcpStream,
    outbound: &mut TcpStream,
) -> io::Result<(u64, u64)> {
    forward_bidirectional_userspace(inbound, outbound).await
}

#[cfg(target_os = "linux")]
fn is_benign_half_close(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

#[cfg(target_os = "linux")]
async fn splice_one_way(src: &TcpStream, dst: &TcpStream) -> io::Result<u64> {
    use std::os::fd::{AsRawFd, RawFd};
    use std::ptr;
    use tokio::io::Interest;

    const SPLICE_CHUNK: usize = 256 * 1024;
    const PIPE_TARGET_SIZE: libc::c_int = 256 * 1024;

    struct SplicePipe {
        read_fd: RawFd,
        write_fd: RawFd,
    }

    impl SplicePipe {
        fn new() -> io::Result<Self> {
            let mut fds = [-1 as RawFd; 2];
            // SAFETY: `fds` points to a valid 2-element RawFd array.
            let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            // Best-effort pipe capacity bump to reduce splice syscall frequency.
            // SAFETY: `fds[1]` is a valid open pipe fd.
            unsafe {
                let _ = libc::fcntl(fds[1], libc::F_SETPIPE_SZ, PIPE_TARGET_SIZE);
            }
            Ok(Self {
                read_fd: fds[0],
                write_fd: fds[1],
            })
        }
    }

    impl Drop for SplicePipe {
        fn drop(&mut self) {
            // SAFETY: Both descriptors are owned by `SplicePipe`.
            unsafe {
                libc::close(self.read_fd);
                libc::close(self.write_fd);
            }
        }
    }

    let pipe = SplicePipe::new()?;
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut buffered: usize = 0;
    let mut total_copied: u64 = 0;
    let mut eof = false;

    loop {
        if buffered == 0 && !eof {
            src.readable().await?;
            match src.try_io(Interest::READABLE, || {
                // SAFETY: `src_fd` is a valid non-blocking socket and `pipe.write_fd` is a valid non-blocking pipe.
                let n = unsafe {
                    libc::splice(
                        src_fd,
                        ptr::null_mut(),
                        pipe.write_fd,
                        ptr::null_mut(),
                        SPLICE_CHUNK,
                        libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(0) => eof = true,
                Ok(n) => buffered += n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }

        while buffered > 0 {
            dst.writable().await?;
            match dst.try_io(Interest::WRITABLE, || {
                // SAFETY: `pipe.read_fd` is a valid non-blocking pipe and `dst_fd` is a valid non-blocking socket.
                let n = unsafe {
                    libc::splice(
                        pipe.read_fd,
                        ptr::null_mut(),
                        dst_fd,
                        ptr::null_mut(),
                        buffered,
                        libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "splice wrote zero bytes to destination socket",
                    ));
                }
                Ok(n) => {
                    buffered -= n;
                    total_copied = total_copied.saturating_add(n as u64);
                    PROXY_SPLICE_BYTES.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }

        if eof && buffered == 0 {
            // Propagate TCP half-close so peer sees EOF while reverse direction finishes.
            // SAFETY: `dst_fd` is a valid open socket descriptor.
            unsafe {
                let _ = libc::shutdown(dst_fd, libc::SHUT_WR);
            }
            return Ok(total_copied);
        }
    }
}

async fn proxy_connection(
    mut inbound: TcpStream,
    registry: Arc<EndpointRegistry>,
    target_service: Arc<Option<(String, String)>>,
    listen_port: u16,
    sockmap: Option<Arc<SockmapDataplane>>,
) {
    let snap = registry.snapshot();
    let se = match target_service.as_ref() {
        Some((ns, name)) => snap.get_service(ns, name),
        None => snap
            .get_by_port(listen_port)
            .or_else(|| snap.first_service()),
    };
    let Some(se) = se else {
        return;
    };

    // Attempt connection with automatic failover across all healthy endpoints
    let max_attempts = se.endpoints.len().min(64);
    let mut skip_mask = 0u64;
    let mut connected: Option<(TcpStream, ActiveConnGuard)> = None;

    let peer_ip = inbound.peer_addr().ok().map(|a| a.ip());
    for _ in 0..max_attempts {
        let Some((idx, ep)) = se.pick_backend_for_client(peer_ip, skip_mask) else {
            break;
        };
        ep.active_conns.fetch_add(1);
        let guard = ActiveConnGuard(Arc::clone(&ep.active_conns));
        match tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(ep.addr)).await {
            Ok(Ok(outbound)) => {
                kernel_tune::tune_tcp_stream(&outbound);
                connected = Some((outbound, guard));
                break;
            }
            _ => {
                drop(guard);
                if idx < 64 {
                    skip_mask |= 1u64 << idx;
                }
            }
        }
    }

    let Some((mut outbound, _guard)) = connected else {
        return;
    };

    if let Some(sm) = sockmap
        && let (Ok(SocketAddr::V4(src)), Ok(SocketAddr::V4(dst))) =
            (inbound.peer_addr(), outbound.peer_addr())
    {
        let key = SockKey::from_addrs(src, dst);
        let _ = sm.forward_streams(key, inbound, outbound).await;
    } else {
        let _ = forward_bidirectional(&mut inbound, &mut outbound).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_pattern(len: usize, seed: u8) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = seed.wrapping_add((i % 251) as u8);
        }
        buf
    }

    async fn run_bidirectional_transfer(
        use_splice: bool,
        payload_size: usize,
    ) -> (u64, u64, Duration) {
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let c2s_payload = Arc::new(make_pattern(payload_size, 0x3A));
        let s2c_payload = Arc::new(make_pattern(payload_size, 0xC5));

        let c2s_expected = Arc::clone(&c2s_payload);
        let s2c_send = Arc::clone(&s2c_payload);
        let backend_task = tokio::spawn(async move {
            let (mut sock, _) = backend_listener.accept().await.unwrap();
            let (mut r, mut w) = sock.split();
            let send_fut = async {
                w.write_all(&s2c_send).await.unwrap();
                w.shutdown().await.unwrap();
            };
            let recv_fut = async {
                let mut got = Vec::with_capacity(c2s_expected.len());
                r.read_to_end(&mut got).await.unwrap();
                assert_eq!(got.len(), c2s_expected.len());
                assert_eq!(got, *c2s_expected);
            };
            tokio::join!(send_fut, recv_fut);
        });

        let proxy_task = tokio::spawn(async move {
            let (mut inbound, _) = proxy_listener.accept().await.unwrap();
            let mut outbound = TcpStream::connect(backend_addr).await.unwrap();
            if use_splice {
                forward_bidirectional(&mut inbound, &mut outbound)
                    .await
                    .unwrap()
            } else {
                forward_bidirectional_userspace(&mut inbound, &mut outbound)
                    .await
                    .unwrap()
            }
        });

        let start = std::time::Instant::now();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut cr, mut cw) = client.split();
        let c_send = async {
            cw.write_all(&c2s_payload).await.unwrap();
            cw.shutdown().await.unwrap();
        };
        let c_recv = async {
            let mut got = Vec::with_capacity(s2c_payload.len());
            cr.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), s2c_payload.len());
            assert_eq!(got, *s2c_payload);
        };
        tokio::join!(c_send, c_recv);
        let elapsed = start.elapsed();

        let (ab, ba) = proxy_task.await.unwrap();
        backend_task.await.unwrap();
        (ab, ba, elapsed)
    }

    #[tokio::test]
    async fn splice_forward_16mib_bidirectional_integrity() {
        const SIZE: usize = 16 * 1024 * 1024;
        let before = proxy_forward_metrics();
        let (ab, ba, _elapsed) = run_bidirectional_transfer(true, SIZE).await;
        assert_eq!(ab, SIZE as u64);
        assert_eq!(ba, SIZE as u64);
        let after = proxy_forward_metrics();
        #[cfg(target_os = "linux")]
        assert!(
            after.splice_bytes_total >= before.splice_bytes_total + (SIZE as u64 * 2),
            "splice counter must advance by transferred bytes"
        );
    }

    #[tokio::test]
    async fn userspace_forward_4mib_bidirectional_integrity() {
        const SIZE: usize = 4 * 1024 * 1024;
        let before = proxy_forward_metrics();
        let (ab, ba, _elapsed) = run_bidirectional_transfer(false, SIZE).await;
        assert_eq!(ab, SIZE as u64);
        assert_eq!(ba, SIZE as u64);
        let after = proxy_forward_metrics();
        assert!(
            after.userspace_bytes_total >= before.userspace_bytes_total + (SIZE as u64 * 2),
            "userspace counter must advance by transferred bytes"
        );
    }

    #[cfg(target_os = "linux")]
    fn process_cpu_micros() -> (u64, u64) {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `usage` is a valid writable rusage struct.
        unsafe {
            libc::getrusage(libc::RUSAGE_SELF, &mut usage);
        }
        let user_us = (usage.ru_utime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(usage.ru_utime.tv_usec as u64);
        let sys_us = (usage.ru_stime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(usage.ru_stime.tv_usec as u64);
        (user_us, sys_us)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run explicitly with --release -- --ignored --nocapture for A/B throughput measurement"]
    async fn splice_vs_userspace_ab_benchmark() {
        const CHUNK_PER_DIR: usize = 64 * 1024 * 1024;
        const ITERS: usize = 4;
        let total_bytes = (CHUNK_PER_DIR as u64) * 2 * (ITERS as u64);

        // Warmup
        let _ = run_bidirectional_transfer(false, 4 * 1024 * 1024).await;
        let _ = run_bidirectional_transfer(true, 4 * 1024 * 1024).await;

        let (u0, s0) = process_cpu_micros();
        let mut userspace_wall = Duration::ZERO;
        for _ in 0..ITERS {
            let (ab, ba, d) = run_bidirectional_transfer(false, CHUNK_PER_DIR).await;
            assert_eq!(ab, CHUNK_PER_DIR as u64);
            assert_eq!(ba, CHUNK_PER_DIR as u64);
            userspace_wall += d;
        }
        let (u1, s1) = process_cpu_micros();

        let (u2, s2) = process_cpu_micros();
        let mut splice_wall = Duration::ZERO;
        for _ in 0..ITERS {
            let (ab, ba, d) = run_bidirectional_transfer(true, CHUNK_PER_DIR).await;
            assert_eq!(ab, CHUNK_PER_DIR as u64);
            assert_eq!(ba, CHUNK_PER_DIR as u64);
            splice_wall += d;
        }
        let (u3, s3) = process_cpu_micros();

        let total_gib = total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let userspace_gibs = total_gib / userspace_wall.as_secs_f64();
        let splice_gibs = total_gib / splice_wall.as_secs_f64();
        let u_cpu_ms = ((u1 - u0) + (s1 - s0)) as f64 / 1000.0;
        let s_cpu_ms = ((u3 - u2) + (s3 - s2)) as f64 / 1000.0;

        println!(
            "AB_BENCH total_mib={} userspace_ms={:.2} userspace_gibs={:.3} userspace_cpu_ms={:.2} (user={:.2} sys={:.2}) splice_ms={:.2} splice_gibs={:.3} splice_cpu_ms={:.2} (user={:.2} sys={:.2})",
            total_bytes / (1024 * 1024),
            userspace_wall.as_secs_f64() * 1000.0,
            userspace_gibs,
            u_cpu_ms,
            (u1 - u0) as f64 / 1000.0,
            (s1 - s0) as f64 / 1000.0,
            splice_wall.as_secs_f64() * 1000.0,
            splice_gibs,
            s_cpu_ms,
            (u3 - u2) as f64 / 1000.0,
            (s3 - s2) as f64 / 1000.0,
        );
    }
}
