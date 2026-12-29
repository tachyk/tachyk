//! Tests for hardened key storage (roadmap 3.4).
//!
//! Each test runs in its own child process (the test binary re-executed with
//! `--exact`), so the process-wide backend selection, `RLIMIT_MEMLOCK`, and the
//! secret-memory counters are isolated from other tests.

use crate::secret_memory::{
    SecretMemory, SecretMemoryBackend, SecretMemoryMode, address_in_secretmem_mapping,
    configure_secret_memory, memfd_secret_available, secret_memory_stats,
};
use std::io::{Read, Seek, SeekFrom};
use std::process::Command;

const CHILD_ENV: &str = "TACHYK_SECRET_MEMORY_TEST_CHILD";
const PATTERN: [u8; 32] = [0xA5; 32];

/// Re-executes this test binary for `name` and returns its output.
fn run_child(name: &str, memlock_limit: Option<u64>, mode: Option<&str>) -> std::process::Output {
    let exe = std::env::current_exe().expect("current test executable");
    let mut cmd = Command::new(exe);
    cmd.args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .env_remove(super::SECRET_MEMORY_ENV);
    if let Some(mode) = mode {
        cmd.env(super::SECRET_MEMORY_ENV, mode);
    }
    if let Some(limit) = memlock_limit {
        limit_memlock_in_child(&mut cmd, limit);
    }
    cmd.output().expect("spawn child test process")
}

#[cfg(target_os = "linux")]
fn limit_memlock_in_child(cmd: &mut Command, limit: u64) {
    use std::os::unix::process::CommandExt;
    // SAFETY: setrlimit is async-signal-safe and the closure allocates nothing.
    unsafe {
        cmd.pre_exec(move || {
            let rl = libc::rlimit {
                rlim_cur: limit,
                rlim_max: limit,
            };
            if libc::setrlimit(libc::RLIMIT_MEMLOCK, &rl) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(not(target_os = "linux"))]
fn limit_memlock_in_child(_cmd: &mut Command, _limit: u64) {}

fn in_child() -> bool {
    std::env::var_os(CHILD_ENV).is_some()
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

/// Reads `len` bytes at `addr` in this process through `/proc/self/mem`.
#[cfg(target_os = "linux")]
fn read_via_proc_mem(addr: usize, len: usize) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open("/proc/self/mem")?;
    f.seek(SeekFrom::Start(addr as u64))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Reads `len` bytes at `addr` in this process through `process_vm_readv(2)`.
#[cfg(target_os = "linux")]
fn read_via_process_vm_readv(addr: usize, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: len,
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: len,
    };
    // SAFETY: both iovecs describe valid buffers of `len` bytes in this process.
    let rc = unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        buf.truncate(rc as usize);
        Ok(buf)
    }
}

#[cfg(target_os = "linux")]
fn anonymous_heap_address() -> usize {
    let v = vec![0x5Au8; 32];
    let addr = v.as_ptr() as usize;
    std::mem::forget(v);
    addr
}

#[test]
fn mode_parsing_accepts_documented_values() {
    assert_eq!(SecretMemoryMode::parse("auto"), Ok(SecretMemoryMode::Auto));
    assert_eq!(
        SecretMemoryMode::parse("memfd-secret"),
        Ok(SecretMemoryMode::MemfdSecret)
    );
    assert_eq!(
        SecretMemoryMode::parse("MEMFD_SECRET"),
        Ok(SecretMemoryMode::MemfdSecret)
    );
    assert_eq!(SecretMemoryMode::parse("mmap"), Ok(SecretMemoryMode::Mmap));
    assert!(SecretMemoryMode::parse("swap").is_err());
    assert!(configure_secret_memory("bogus").is_err());
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    #[test]
    fn child_memfd_secret_blocks_proc_mem_and_process_vm_readv() {
        if !in_child() {
            let out = run_child(
                "secret_memory::tests::linux::child_memfd_secret_blocks_proc_mem_and_process_vm_readv",
                None,
                Some("auto"),
            );
            assert_child_ok(&out);
            return;
        }
        if !memfd_secret_available() {
            eprintln!("memfd_secret unavailable on this kernel; skipping");
            return;
        }
        let secret = SecretMemory::from_slice(&PATTERN);
        assert_eq!(secret.backend(), SecretMemoryBackend::MemfdSecret);
        assert_eq!(secret.as_slice(), &PATTERN);
        let addr = secret.expose_addr();
        assert!(address_in_secretmem_mapping(addr));
        assert!(secret.is_locked());
        assert!(secret.is_dontdump());

        let proc_err =
            read_via_proc_mem(addr, PATTERN.len()).expect_err("/proc/self/mem must fail");
        assert_eq!(proc_err.raw_os_error(), Some(libc::EIO));
        let vm_err =
            read_via_process_vm_readv(addr, PATTERN.len()).expect_err("process_vm_readv must fail");
        assert_eq!(vm_err.raw_os_error(), Some(libc::EFAULT));

        // Control: ordinary memory in the same process is readable through both paths.
        let heap = anonymous_heap_address();
        assert_eq!(read_via_proc_mem(heap, 32).unwrap(), vec![0x5A; 32]);
        assert_eq!(read_via_process_vm_readv(heap, 32).unwrap(), vec![0x5A; 32]);
    }

    #[test]
    fn child_mmap_mode_uses_locked_dontdump_fallback() {
        if !in_child() {
            let out = run_child(
                "secret_memory::tests::linux::child_mmap_mode_uses_locked_dontdump_fallback",
                None,
                Some("mmap"),
            );
            assert_child_ok(&out);
            return;
        }
        let secret = SecretMemory::from_slice(&PATTERN);
        assert_eq!(secret.backend(), SecretMemoryBackend::Mmap);
        assert_eq!(secret.as_slice(), &PATTERN);
        assert!(!address_in_secretmem_mapping(secret.expose_addr()));
        assert!(secret.is_dontdump());
        // The fallback stays readable by the owner through /proc/self/mem.
        assert_eq!(
            read_via_proc_mem(secret.expose_addr(), PATTERN.len()).unwrap(),
            PATTERN
        );
        let stats = secret_memory_stats();
        assert_eq!(stats.live_mmap, 1);
        assert_eq!(stats.live_memfd_secret, 0);
    }

    #[test]
    fn child_zero_memlock_limit_falls_back_without_sigbus() {
        if !in_child() {
            let out = run_child(
                "secret_memory::tests::linux::child_zero_memlock_limit_falls_back_without_sigbus",
                Some(0),
                Some("auto"),
            );
            assert_child_ok(&out);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                stderr
                    .matches("warning: memfd_secret key storage unavailable")
                    .count(),
                1,
                "fallback must be logged exactly once: {stderr}"
            );
            assert!(stderr.contains("RLIMIT_MEMLOCK"), "{stderr}");
            return;
        }
        for _ in 0..4 {
            let secret = SecretMemory::from_slice(&PATTERN);
            assert_ne!(secret.backend(), SecretMemoryBackend::MemfdSecret);
            assert_eq!(secret.as_slice(), &PATTERN);
        }
        assert!(!memfd_secret_available());
    }

    #[test]
    fn child_large_secret_uses_dedicated_secretmem_mapping() {
        if !in_child() {
            let out = run_child(
                "secret_memory::tests::linux::child_large_secret_uses_dedicated_secretmem_mapping",
                None,
                Some("memfd-secret"),
            );
            assert_child_ok(&out);
            return;
        }
        if !memfd_secret_available() {
            eprintln!("memfd_secret unavailable on this kernel; skipping");
            return;
        }
        let big = vec![0x3C; 10_000];
        let secret = SecretMemory::from_slice(&big);
        assert_eq!(secret.backend(), SecretMemoryBackend::MemfdSecret);
        assert_eq!(secret.as_slice(), &big[..]);
        assert!(address_in_secretmem_mapping(secret.expose_addr()));
        let err = read_via_proc_mem(secret.expose_addr(), 64).expect_err("must fail");
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
    }

    #[test]
    fn child_drop_zeroizes_arena_slot() {
        if !in_child() {
            let out = run_child(
                "secret_memory::tests::linux::child_drop_zeroizes_arena_slot",
                None,
                Some("auto"),
            );
            assert_child_ok(&out);
            return;
        }
        if !memfd_secret_available() {
            eprintln!("memfd_secret unavailable on this kernel; skipping");
            return;
        }
        for _ in 0..8 {
            let secret = SecretMemory::from_slice(&PATTERN);
            assert_eq!(secret.backend(), SecretMemoryBackend::MemfdSecret);
            let addr = secret.expose_addr();
            assert_eq!(
                crate::secret_memory::drop_and_check_wiped(secret),
                Some(true),
                "arena slot at {addr:#x} was not wiped on drop"
            );
        }
        // A reused slot must not leak the previous secret into a new allocation.
        let fresh = SecretMemory::zeroed(PATTERN.len());
        assert!(fresh.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn child_metrics_report_backend_and_live_keys() {
        if !in_child() {
            let out = run_child(
                "secret_memory::tests::linux::child_metrics_report_backend_and_live_keys",
                None,
                Some("auto"),
            );
            assert_child_ok(&out);
            return;
        }
        let before = secret_memory_stats();
        let a = SecretMemory::from_slice(&PATTERN);
        let b = a.clone();
        let text = super::super::SecretString::from(String::from("pem"));
        assert_eq!(text.as_str(), "pem");
        let stats = secret_memory_stats();
        let live =
            |s: &super::super::SecretMemoryStats| s.live_memfd_secret + s.live_mmap + s.live_heap;
        assert_eq!(live(&stats), live(&before) + 3);
        drop(b);
        assert_eq!(live(&secret_memory_stats()), live(&before) + 2);
        let rendered = super::super::render_prometheus_metrics();
        assert!(rendered.contains("tachyk_secret_memory_memfd_secret_available "));
        assert!(rendered.contains("tachyk_secret_memory_keys{backend=\"mmap\"}"));
        assert!(rendered.contains("tachyk_secret_memory_mode{mode=\"auto\"} 1"));
    }

    #[test]
    fn child_probe_detects_faulting_mapping_without_crashing_parent() {
        if !in_child() {
            let out = run_child(
                "secret_memory::tests::linux::child_probe_detects_faulting_mapping_without_crashing_parent",
                None,
                Some("auto"),
            );
            assert_child_ok(&out);
            return;
        }
        // SAFETY: sysconf has no memory-safety preconditions.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        // SAFETY: requests a new anonymous mapping.
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                ps * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(map, libc::MAP_FAILED);
        // SAFETY: the mapping contains two pages.
        let second = unsafe { map.cast::<u8>().add(ps) };
        extern "C" fn parent_handler(_: libc::c_int) {
            // SAFETY: terminates only if the parent itself faults.
            unsafe { libc::_exit(99) };
        }
        // SAFETY: installs a signal handler with the required C ABI.
        let previous = unsafe {
            libc::signal(
                libc::SIGSEGV,
                parent_handler as *const () as libc::sighandler_t,
            )
        };
        // SAFETY: the second page belongs to the mapping created above.
        assert_eq!(
            unsafe { libc::mprotect(second.cast(), ps, libc::PROT_NONE) },
            0
        );
        assert!(crate::secret_memory::linux::fault_in_child(map.cast(), ps));
        assert!(!crate::secret_memory::linux::fault_in_child(
            map.cast(),
            ps * 2
        ));
        // SAFETY: restores the previous handler and releases the mapping.
        unsafe {
            libc::signal(libc::SIGSEGV, previous);
            libc::munmap(map, ps * 2);
        }
        let reason = crate::secret_memory::recorded_fallback_reason().unwrap();
        assert!(reason.contains("SIGSEGV"), "{reason}");
    }

    #[test]
    fn child_explicit_mmap_mode_does_not_log_fallback() {
        if !in_child() {
            let out = run_child(
                "secret_memory::tests::linux::child_explicit_mmap_mode_does_not_log_fallback",
                None,
                Some("mmap"),
            );
            assert_child_ok(&out);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stderr.contains("warning: memfd_secret key storage unavailable"),
                "{stderr}"
            );
            return;
        }
        let secret = SecretMemory::from_slice(&PATTERN);
        assert_eq!(secret.backend(), SecretMemoryBackend::Mmap);
        let status = crate::secret_memory::secret_memory_status();
        assert!(!status.fallback);
        assert_eq!(status.backend, SecretMemoryBackend::Mmap);
    }

    fn deny_memfd_secret(errno: u32) -> bool {
        let insn = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        };
        let filter = [
            insn(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
            insn(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                0,
                1,
                libc::SYS_memfd_secret as u32,
            ),
            insn(
                libc::BPF_RET | libc::BPF_K,
                0,
                0,
                libc::SECCOMP_RET_ERRNO | errno,
            ),
            insn(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr() as *mut libc::sock_filter,
        };
        // SAFETY: prctl arguments are integers or a pointer to a live, valid filter.
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &program as *const libc::sock_fprog,
                ) == 0
        }
    }

    #[test]
    fn child_enosys_syscall_falls_back_and_reports_errno() {
        blocked_syscall(
            "secret_memory::tests::linux::child_enosys_syscall_falls_back_and_reports_errno",
            libc::ENOSYS,
        );
    }

    #[test]
    fn child_eperm_syscall_falls_back_and_reports_errno() {
        blocked_syscall(
            "secret_memory::tests::linux::child_eperm_syscall_falls_back_and_reports_errno",
            libc::EPERM,
        );
    }

    fn blocked_syscall(name: &str, errno: libc::c_int) {
        if !in_child() {
            let out = run_child(name, None, Some("auto"));
            assert_child_ok(&out);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.contains("seccomp unavailable; skipping") {
                assert_eq!(
                    stderr
                        .matches("warning: memfd_secret key storage unavailable")
                        .count(),
                    1,
                    "{stderr}"
                );
                assert!(stderr.contains("memfd_secret(2) failed"), "{stderr}");
                assert!(stderr.contains(&format!("os error {errno}")), "{stderr}");
            }
            return;
        }
        if !deny_memfd_secret(errno as u32) {
            eprintln!("seccomp unavailable; skipping");
            return;
        }
        for len in [32, 32, 10_000] {
            let secret = SecretMemory::from_slice(&vec![9u8; len]);
            assert_eq!(secret.backend(), SecretMemoryBackend::Mmap);
            assert!(secret.is_dontdump());
        }
        assert!(!memfd_secret_available());
        let status = crate::secret_memory::secret_memory_status();
        assert!(status.fallback);
        assert!(status.detail.contains(&format!("os error {errno}")));
    }

    #[test]
    fn child_status_reports_runtime_backend() {
        if !in_child() {
            let out = run_child(
                "secret_memory::tests::linux::child_status_reports_runtime_backend",
                None,
                Some("memfd-secret"),
            );
            assert_child_ok(&out);
            return;
        }
        let status = crate::secret_memory::secret_memory_status();
        let secret = SecretMemory::from_slice(&PATTERN);
        assert_eq!(status.backend, secret.backend());
        assert_eq!(
            status.fallback,
            secret.backend() != SecretMemoryBackend::MemfdSecret
        );
        if status.fallback {
            assert!(secret.is_dontdump());
            assert!(status.detail.contains("falling back"));
        }
    }
}
