//! Reproducible release-mode benchmarks for Kernel Phase 3 features.
//! Run with:
//!   cargo test --release -p tachyk-api --test kernel_phase3_bench -- --ignored --nocapture

#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(target_os = "linux")]
use std::time::Instant;
#[cfg(target_os = "linux")]
use tachyk_api::{
    SeccompProfile, TcpListenerTuneOptions, apply_seccomp_profile, bind_multi_reuseport_listeners,
    bind_tuned_tcp_listener_with_options,
};
#[cfg(target_os = "linux")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;

#[cfg(target_os = "linux")]
async fn run_accept_burst(
    listeners: Vec<tokio::net::TcpListener>,
    total_conns: usize,
    workers: usize,
) -> f64 {
    let addr = listeners[0].local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let mut srv_handles = Vec::with_capacity(listeners.len());
    for listener in listeners {
        let acc = Arc::clone(&accepted);
        srv_handles.push(tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                acc.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8];
                    if stream.read_exact(&mut buf).await.is_ok() {
                        let _ = stream.write_all(&buf).await;
                    }
                });
            }
        }));
    }

    let per_worker = total_conns / workers;
    let start = Instant::now();
    let mut clients = Vec::with_capacity(workers);
    for _ in 0..workers {
        clients.push(tokio::spawn(async move {
            for _ in 0..per_worker {
                let mut s = TcpStream::connect(addr).await.expect("connect");
                s.write_all(b"tachyk03").await.expect("write");
                let mut resp = [0u8; 8];
                s.read_exact(&mut resp).await.expect("read");
            }
        }));
    }
    for c in clients {
        c.await.unwrap();
    }
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    for h in srv_handles {
        h.abort();
    }
    assert_eq!(accepted.load(Ordering::Relaxed), per_worker * workers);
    elapsed_ms
}

#[cfg(target_os = "linux")]
#[ignore = "release-mode benchmark; run with --release -- --ignored --nocapture"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_single_vs_multi_reuseport_and_seccomp_overhead() {
    let total_conns = 1600usize;
    let workers = 16usize;
    let rounds = 5usize;

    let mut single_ms = Vec::with_capacity(rounds);
    let mut multi_ms = Vec::with_capacity(rounds);

    for _ in 0..rounds {
        let (l1, _) = bind_tuned_tcp_listener_with_options(
            "127.0.0.1:0".parse().unwrap(),
            TcpListenerTuneOptions::default(),
        )
        .unwrap();
        single_ms.push(run_accept_burst(vec![l1], total_conns, workers).await);

        let opts = TcpListenerTuneOptions {
            enable_reuseport: true,
            defer_accept_secs: None,
            busy_poll_us: None,
            tcp_fastopen_qlen: Some(256),
            send_buf_bytes: Some(512 * 1024),
            recv_buf_bytes: Some(512 * 1024),
        };
        let l4 = bind_multi_reuseport_listeners("127.0.0.1:0".parse().unwrap(), 4, opts).unwrap();
        multi_ms.push(run_accept_burst(l4, total_conns, workers).await);
    }

    single_ms.sort_by(f64::total_cmp);
    multi_ms.sort_by(f64::total_cmp);
    let s_med = single_ms[rounds / 2];
    let m_med = multi_ms[rounds / 2];
    let s_cps = (total_conns as f64) / (s_med / 1000.0);
    let m_cps = (total_conns as f64) / (m_med / 1000.0);
    println!(
        "ACCEPT_BENCH conns={total_conns} workers={workers} single_median_ms={s_med:.2} ({s_cps:.0} conn/s) multi4_tfo_median_ms={m_med:.2} ({m_cps:.0} conn/s)"
    );

    // Measure Seccomp-BPF per-syscall overhead in a forked child so parent stays clean.
    let iters = 200_000u64;
    let t0 = Instant::now();
    for _ in 0..iters {
        // SAFETY: raw getpid syscall.
        let _ = unsafe { libc::syscall(libc::SYS_getpid) };
    }
    let base_ns = t0.elapsed().as_nanos() as f64 / iters as f64;

    let mut pipe_fds = [0i32; 2];
    // SAFETY: valid 2-element pipe buffer.
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    // SAFETY: forked child runs benchmark and writes f64 nanoseconds to pipe.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe { libc::close(pipe_fds[0]) };
        let rep = apply_seccomp_profile(&SeccompProfile::for_serve());
        if !rep.enforced {
            unsafe { libc::_exit(2) };
        }
        let t1 = Instant::now();
        for _ in 0..iters {
            let _ = unsafe { libc::syscall(libc::SYS_getpid) };
        }
        let seccomp_ns = t1.elapsed().as_nanos() as f64 / iters as f64;
        let bytes = seccomp_ns.to_le_bytes();
        unsafe {
            libc::write(pipe_fds[1], bytes.as_ptr().cast(), bytes.len());
            libc::close(pipe_fds[1]);
            libc::_exit(0);
        }
    }
    unsafe { libc::close(pipe_fds[1]) };
    let mut buf = [0u8; 8];
    let n = unsafe { libc::read(pipe_fds[0], buf.as_mut_ptr().cast(), 8) };
    unsafe { libc::close(pipe_fds[0]) };
    let mut st: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &raw mut st, 0) };
    assert_eq!(n, 8);
    let seccomp_ns = f64::from_le_bytes(buf);
    println!(
        "SECCOMP_BENCH iters={iters} baseline_getpid_ns={base_ns:.1} seccomp_serve_getpid_ns={seccomp_ns:.1} delta_ns={:.1}",
        seccomp_ns - base_ns
    );
}
