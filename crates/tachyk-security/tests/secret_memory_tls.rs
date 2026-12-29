//! TLS private keys in hardened secret memory (roadmap 3.4).
//!
//! Each case runs in a child process so the backend selection is isolated.

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection};
use std::io::{Read, Seek, SeekFrom, Write};
use std::process::Command;
use std::sync::Arc;
use tachyk_security::secret_signing::live_secret_signing_keys;
use tachyk_wal::secret_memory::{SecretMemoryBackend, address_in_secretmem_mapping};

const CHILD_ENV: &str = "TACHYK_SECRET_MEMORY_TEST_CHILD";

fn run_child(name: &str, mode: &str) -> std::process::Output {
    let exe = std::env::current_exe().expect("current test executable");
    Command::new(exe)
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .env("TACHYK_SECRET_MEMORY", mode)
        .output()
        .expect("spawn child test process")
}

fn assert_child_ok(out: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child test failed: status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
}

fn transfer(client: &mut ClientConnection, server: &mut ServerConnection) {
    let mut buf = Vec::new();
    client.write_tls(&mut buf).unwrap();
    let mut stream = buf.as_slice();
    while server.read_tls(&mut stream).unwrap() > 0 {
        server.process_new_packets().unwrap();
    }
    let mut buf = Vec::new();
    server.write_tls(&mut buf).unwrap();
    let mut stream = buf.as_slice();
    while client.read_tls(&mut stream).unwrap() > 0 {
        client.process_new_packets().unwrap();
    }
}

/// Full mTLS handshake plus one application-data round trip.
fn handshake(server: Arc<rustls::ServerConfig>, client: Arc<rustls::ClientConfig>) {
    let mut c = ClientConnection::new(client, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut s = ServerConnection::new(server).unwrap();
    for _ in 0..10 {
        transfer(&mut c, &mut s);
        if !c.is_handshaking() && !s.is_handshaking() {
            break;
        }
    }
    assert!(!c.is_handshaking(), "client handshake did not complete");
    assert!(!s.is_handshaking(), "server handshake did not complete");
    c.writer().write_all(b"ping").unwrap();
    let mut buf = Vec::new();
    c.write_tls(&mut buf).unwrap();
    let mut stream = buf.as_slice();
    while s.read_tls(&mut stream).unwrap() > 0 {
        s.process_new_packets().unwrap();
    }
    let mut got = [0u8; 4];
    s.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");
}

#[cfg(target_os = "linux")]
fn proc_mem_errno(addr: usize) -> Option<i32> {
    let mut f = std::fs::File::open("/proc/self/mem").unwrap();
    f.seek(SeekFrom::Start(addr as u64)).unwrap();
    let mut buf = [0u8; 16];
    match f.read_exact(&mut buf) {
        Ok(()) => None,
        Err(e) => e.raw_os_error(),
    }
}

#[cfg(target_os = "linux")]
fn assert_excluded_from_core_dumps(addr: usize) {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut found = false;
    let mut current = false;
    for line in smaps.lines() {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            if current {
                assert!(flags.split_whitespace().any(|flag| flag == "dd"));
                found = true;
            }
            current = false;
        } else if let Some((range, _)) = line.split_once(' ')
            && let Some((start, end)) = range.split_once('-')
            && let (Ok(start), Ok(end)) = (
                usize::from_str_radix(start, 16),
                usize::from_str_radix(end, 16),
            )
        {
            current = addr >= start && addr < end;
        }
    }
    assert!(found, "mapping for {addr:#x} not found");
}

fn check_live_keys() {
    let live = live_secret_signing_keys();
    if !tachyk_wal::secret_memory::memfd_secret_available() {
        // Automatic fallback still keeps every long-lived TLS key in protected storage.
        assert!(
            live.len() >= 3,
            "expected serving, client, and reloadable keys in fallback storage, got {live:?}"
        );
        let expected = if cfg!(target_os = "linux") {
            SecretMemoryBackend::Mmap
        } else {
            SecretMemoryBackend::Heap
        };
        for (backend, addr) in &live {
            assert_eq!(*backend, expected);
            assert!(!address_in_secretmem_mapping(*addr));
            #[cfg(target_os = "linux")]
            assert_excluded_from_core_dumps(*addr);
            #[cfg(not(target_os = "linux"))]
            let _ = addr;
        }
        return;
    }
    assert!(
        live.len() >= 3,
        "expected serving, client, and reloadable keys in secret memory, got {live:?}"
    );
    for (backend, addr) in &live {
        assert_eq!(*backend, SecretMemoryBackend::MemfdSecret);
        assert!(address_in_secretmem_mapping(*addr));
        #[cfg(target_os = "linux")]
        assert_eq!(proc_mem_errno(*addr), Some(5));
    }
}

/// Builds server and client configs through the production constructors and handshakes.
fn exercise_handshakes() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    tachyk_security::init_cluster_certs(dir.path()).unwrap();
    let p = |n: &str| dir.path().join(n);

    let (server, resolver) = tachyk_security::build_reloadable_server_tls_config(
        &p("server.crt"),
        &p("server.key"),
        &p("ca.crt"),
    )
    .unwrap();
    let client =
        tachyk_security::build_client_tls_config(&p("ca.crt"), &p("admin.crt"), &p("admin.key"))
            .unwrap();
    handshake(Arc::clone(&server), Arc::clone(&client));
    eprintln!("after reloadable: {:?}", live_secret_signing_keys());
    // The rotation reload path must keep working with secret-memory keys.
    assert!(!resolver.reload_now().unwrap());
    handshake(server, client);

    let server =
        tachyk_security::build_server_tls_config(&p("server.crt"), &p("server.key"), &p("ca.crt"))
            .unwrap();
    let client =
        tachyk_security::build_client_tls_config(&p("ca.crt"), &p("admin.crt"), &p("admin.key"))
            .unwrap();
    handshake(Arc::clone(&server), Arc::clone(&client));
    if std::env::var("TACHYK_SECRET_MEMORY").as_deref() == Ok("mmap") {
        let live = live_secret_signing_keys();
        assert!(live.len() >= 3, "expected fallback keys, got {live:?}");
        for (backend, addr) in &live {
            assert_eq!(*backend, SecretMemoryBackend::Mmap);
            assert!(!address_in_secretmem_mapping(*addr));
        }
    } else {
        check_live_keys();
    }
    dir
}

#[test]
fn child_tls_keys_live_in_memfd_secret_and_handshakes_succeed() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let out = run_child(
            "child_tls_keys_live_in_memfd_secret_and_handshakes_succeed",
            "auto",
        );
        assert_child_ok(&out);
        return;
    }
    let _dir = exercise_handshakes();

    // Direct signing with a secret-memory key.
    let provider = tachyk_security::fips::active_crypto_provider();
    let pem = std::fs::read(_dir.path().join("server.key")).unwrap();
    let key = tachyk_security::secret_signing::load_private_key_pem(&provider, &pem).unwrap();
    let signer = key
        .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
        .expect("ECDSA P-256 scheme");
    assert!(!signer.sign(b"handshake transcript").unwrap().is_empty());
}

#[test]
fn child_tls_keys_with_mmap_mode_handshake() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let out = run_child("child_tls_keys_with_mmap_mode_handshake", "mmap");
        assert_child_ok(&out);
        return;
    }
    let _dir = exercise_handshakes();
}

/// Overhead measurement, run explicitly with `--ignored --nocapture` in release mode.
#[test]
#[ignore]
fn bench_handshake_overhead() {
    if std::env::var_os(CHILD_ENV).is_none() {
        for mode in ["mmap", "memfd-secret"] {
            let exe = std::env::current_exe().unwrap();
            let out = Command::new(exe)
                .args([
                    "bench_handshake_overhead",
                    "--exact",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD_ENV, "1")
                .env("TACHYK_SECRET_MEMORY", mode)
                .output()
                .unwrap();
            print!("{}", String::from_utf8_lossy(&out.stdout));
            assert!(out.status.success());
        }
        return;
    }
    let mode = std::env::var("TACHYK_SECRET_MEMORY").unwrap_or_default();
    let dir = tempfile::tempdir().unwrap();
    tachyk_security::init_cluster_certs(dir.path()).unwrap();
    let p = |n: &str| dir.path().join(n);
    let server =
        tachyk_security::build_server_tls_config(&p("server.crt"), &p("server.key"), &p("ca.crt"))
            .unwrap();
    let client =
        tachyk_security::build_client_tls_config(&p("ca.crt"), &p("admin.crt"), &p("admin.key"))
            .unwrap();
    for _ in 0..50 {
        handshake(Arc::clone(&server), Arc::clone(&client));
    }
    let n = 1000;
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let t = std::time::Instant::now();
        handshake(Arc::clone(&server), Arc::clone(&client));
        samples.push(t.elapsed().as_nanos() as u64);
    }
    samples.sort_unstable();
    let live = live_secret_signing_keys();
    println!(
        "mode={mode} memfd_available={} live_secret_signing_keys={} handshakes={n} median_us={:.1} p90_us={:.1} min_us={:.1}",
        tachyk_wal::secret_memory::memfd_secret_available(),
        live.len(),
        samples[n / 2] as f64 / 1000.0,
        samples[n * 9 / 10] as f64 / 1000.0,
        samples[0] as f64 / 1000.0
    );

    let mut alloc = Vec::with_capacity(2000);
    for _ in 0..2000 {
        let t = std::time::Instant::now();
        let k = tachyk_wal::secret_memory::SecretMemory::from_slice(&[7u8; 32]);
        std::hint::black_box(k.as_slice()[0]);
        alloc.push(t.elapsed().as_nanos() as u64);
        drop(k);
    }
    alloc.sort_unstable();
    println!(
        "mode={mode} secret_alloc_median_ns={} p90_ns={}",
        alloc[1000], alloc[1800]
    );
}
