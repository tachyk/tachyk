//! Dedicated-CPU benchmark comparing Linux kTLS offload vs userspace rustls.
//!
//! Usage:
//!   cargo run --release -p tachyk-security --example ktls_bench -- [--mib 512] [--runs 3] [--chunk-kib 64]

use std::sync::Arc;
use std::time::Instant;

use rustls::pki_types::ServerName;
use tachyk_security::{
    KtlsCapabilities, KtlsComponent, KtlsMode, accept_maybe_ktls, build_client_tls_config,
    build_server_tls_config, connect_maybe_ktls, init_cluster_certs,
    prepare_client_config_for_ktls, prepare_server_config_for_ktls,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Debug, Clone, Copy)]
struct CpuTimes {
    user_s: f64,
    sys_s: f64,
}

#[cfg(unix)]
fn process_cpu_times() -> CpuTimes {
    // SAFETY: rusage is zero-initialized POD and RUSAGE_SELF is valid on Unix.
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut ru);
        let user_s = ru.ru_utime.tv_sec as f64 + (ru.ru_utime.tv_usec as f64) * 1e-6;
        let sys_s = ru.ru_stime.tv_sec as f64 + (ru.ru_stime.tv_usec as f64) * 1e-6;
        CpuTimes { user_s, sys_s }
    }
}

#[cfg(not(unix))]
fn process_cpu_times() -> CpuTimes {
    CpuTimes {
        user_s: 0.0,
        sys_s: 0.0,
    }
}

struct RunResult {
    mib_per_s: f64,
    wall_s: f64,
    user_cpu_s: f64,
    sys_cpu_s: f64,
    cpu_s_per_gib: f64,
    server_ktls: bool,
    client_ktls: bool,
}

async fn run_one(
    srv_cfg: &Arc<rustls::ServerConfig>,
    cli_cfg: &Arc<rustls::ClientConfig>,
    mode: KtlsMode,
    total_bytes: usize,
    chunk_bytes: usize,
) -> RunResult {
    let srv_prep = prepare_server_config_for_ktls(srv_cfg, mode);
    let cli_prep = prepare_client_config_for_ktls(cli_cfg, mode);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let acceptor = TlsAcceptor::from(srv_prep);
    let connector = TlsConnector::from(cli_prep);

    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let _ = tcp.set_nodelay(true);
        let mut accepted = accept_maybe_ktls(&acceptor, tcp, mode, KtlsComponent::Api)
            .await
            .expect("accept_maybe_ktls");
        let is_ktls = accepted.stream.is_ktls();
        let mut buf = vec![0u8; chunk_bytes];
        let mut received = 0usize;
        while received < total_bytes {
            let n = accepted.stream.read(&mut buf).await.expect("server read");
            if n == 0 {
                break;
            }
            received += n;
        }
        assert_eq!(received, total_bytes, "server received full payload");
        accepted.stream.write_all(b"OK").await.expect("ack");
        let _ = accepted.stream.shutdown().await;
        is_ktls
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let _ = tcp.set_nodelay(true);
    let sni = ServerName::try_from("localhost").unwrap().to_owned();
    let mut client = connect_maybe_ktls(&connector, sni, tcp, mode, KtlsComponent::Api)
        .await
        .expect("connect_maybe_ktls");
    let client_ktls = client.is_ktls();

    let chunk = vec![0x5Au8; chunk_bytes];
    let cpu_before = process_cpu_times();
    let t0 = Instant::now();

    let mut sent = 0usize;
    while sent < total_bytes {
        let to_send = (total_bytes - sent).min(chunk_bytes);
        client.write_all(&chunk[..to_send]).await.expect("write");
        sent += to_send;
    }
    client.flush().await.expect("flush");
    let mut ack = [0u8; 2];
    client.read_exact(&mut ack).await.expect("read ack");
    assert_eq!(&ack, b"OK");
    let _ = client.shutdown().await;

    let server_ktls = srv_task.await.expect("server join");
    let wall_s = t0.elapsed().as_secs_f64();
    let cpu_after = process_cpu_times();

    let user_cpu_s = (cpu_after.user_s - cpu_before.user_s).max(0.0);
    let sys_cpu_s = (cpu_after.sys_s - cpu_before.sys_s).max(0.0);
    let gib = (total_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let mib = (total_bytes as f64) / (1024.0 * 1024.0);

    RunResult {
        mib_per_s: mib / wall_s,
        wall_s,
        user_cpu_s,
        sys_cpu_s,
        cpu_s_per_gib: (user_cpu_s + sys_cpu_s) / gib,
        server_ktls,
        client_ktls,
    }
}

fn median(vals: &mut [f64]) -> f64 {
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        0.5 * (vals[n / 2 - 1] + vals[n / 2])
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let mut mib: usize = 512;
    let mut runs: usize = 5;
    let mut chunk_kib: usize = 64;

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mib" => {
                i += 1;
                mib = args[i].parse().expect("valid --mib");
            }
            "--runs" => {
                i += 1;
                runs = args[i].parse().expect("valid --runs");
            }
            "--chunk-kib" => {
                i += 1;
                chunk_kib = args[i].parse().expect("valid --chunk-kib");
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let caps = KtlsCapabilities::probe();
    println!("kTLS capabilities: {}", caps.summary());
    println!("Config: payload={mib} MiB, chunk={chunk_kib} KiB, runs={runs}");

    let dir = tempfile::tempdir().expect("tempdir");
    init_cluster_certs(dir.path()).expect("init_cluster_certs");
    let srv_cfg = build_server_tls_config(
        &dir.path().join("server.crt"),
        &dir.path().join("server.key"),
        &dir.path().join("ca.crt"),
    )
    .expect("server tls");
    let cli_cfg = build_client_tls_config(
        &dir.path().join("ca.crt"),
        &dir.path().join("admin.crt"),
        &dir.path().join("admin.key"),
    )
    .expect("client tls");

    let total_bytes = mib * 1024 * 1024;
    let chunk_bytes = chunk_kib * 1024;

    let mut modes = vec![KtlsMode::Off];
    if caps.any_supported() && !caps.fips_blocked {
        modes.push(KtlsMode::On);
    } else {
        println!("Note: kernel TLS ULP unavailable or FIPS build; running userspace rustls only.");
    }

    for mode in modes {
        // Warmup run (64 MiB)
        let _ = run_one(&srv_cfg, &cli_cfg, mode, 64 * 1024 * 1024, chunk_bytes).await;

        let mut tputs = Vec::with_capacity(runs);
        let mut cpu_per_gib = Vec::with_capacity(runs);
        let mut user_per_gib = Vec::with_capacity(runs);
        let mut sys_per_gib = Vec::with_capacity(runs);
        let gib = (total_bytes as f64) / (1024.0 * 1024.0 * 1024.0);

        for r in 1..=runs {
            let res = run_one(&srv_cfg, &cli_cfg, mode, total_bytes, chunk_bytes).await;
            println!(
                "mode={mode} run={r}/{runs} server_ktls={} client_ktls={} throughput={:.1} MiB/s wall={:.3}s user_cpu={:.3}s sys_cpu={:.3}s cpu_per_gib={:.3}s/GiB",
                res.server_ktls,
                res.client_ktls,
                res.mib_per_s,
                res.wall_s,
                res.user_cpu_s,
                res.sys_cpu_s,
                res.cpu_s_per_gib,
            );
            tputs.push(res.mib_per_s);
            cpu_per_gib.push(res.cpu_s_per_gib);
            user_per_gib.push(res.user_cpu_s / gib);
            sys_per_gib.push(res.sys_cpu_s / gib);
        }

        let med_tput = median(&mut tputs);
        let med_cpu = median(&mut cpu_per_gib);
        let med_user = median(&mut user_per_gib);
        let med_sys = median(&mut sys_per_gib);
        println!(
            "MEDIAN mode={mode} throughput={:.1} MiB/s ({:.2} GiB/s) total_cpu={:.3} s/GiB (user={:.3} s/GiB, sys={:.3} s/GiB)",
            med_tput,
            med_tput / 1024.0,
            med_cpu,
            med_user,
            med_sys,
        );
    }
}
