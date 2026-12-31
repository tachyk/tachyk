//! Attack-style regression tests for Linux kernel security hardening.
//!
//! Each test executes the attack inside a forked child process (so irreversible
//! process-wide restrictions like Landlock, Seccomp, and PR_SET_MDWE never affect
//! sibling tests in the cargo test runner) and asserts that the kernel blocks the
//! attack with EPERM / EACCES / ELOOP / EXDEV.

#![cfg(target_os = "linux")]

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::symlink;
use std::path::Path;
use tachyk_api::{
    KernelSecurityInventory, LandlockPolicy, SeccompProfile, apply_landlock_sandbox, apply_mdwe,
    apply_process_non_dumpable, apply_seccomp_profile, openat2_beneath, probe_landlock_abi_version,
    probe_mdwe_supported, probe_openat2_supported, probe_seccomp_available,
};

/// Runs `f` inside a forked child process; exits 0 if `f` returns Ok(()),
/// non-zero otherwise, and asserts the child exited cleanly with status 0.
fn run_in_forked_child<F: FnOnce() -> Result<(), String>>(label: &str, f: F) {
    // SAFETY: fork() in a single-threaded test helper; child calls _exit() immediately.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "{label}: fork failed");
    if pid == 0 {
        let code = match f() {
            Ok(()) => 0,
            Err(msg) => {
                eprintln!("[{label}] child attack assertion failed: {msg}");
                1
            }
        };
        // SAFETY: Immediate async-signal-safe termination of forked child.
        unsafe { libc::_exit(code) };
    }
    let mut status: libc::c_int = 0;
    // SAFETY: Valid pid and status pointer.
    let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
    assert_eq!(waited, pid, "{label}: waitpid failed");
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "{label}: child failed with raw status {status}"
    );
}

#[test]
fn attack_workload_cannot_ptrace_or_read_other_process_memory() {
    if !probe_seccomp_available() {
        eprintln!("seccomp unavailable on this kernel; skipping");
        return;
    }
    run_in_forked_child("ptrace_and_process_vm_readv_denied", || {
        assert!(apply_process_non_dumpable());
        let report = apply_seccomp_profile(&SeccompProfile::for_workload());
        if !report.enforced {
            return Err(format!("seccomp not enforced: {:?}", report.reason));
        }
        // Attempt ptrace(PTRACE_ATTACH, ppid)
        let ppid = unsafe { libc::getppid() };
        let rc = unsafe { libc::ptrace(libc::PTRACE_ATTACH, ppid, 0, 0) };
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if rc == 0 || errno != libc::EPERM {
            return Err(format!("expected ptrace EPERM, got rc={rc} errno={errno}"));
        }
        // Attempt process_vm_readv against parent
        let mut buf = [0u8; 8];
        let local = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let remote = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: buf.len(),
        };
        let vm_rc = unsafe {
            libc::syscall(
                libc::SYS_process_vm_readv,
                ppid,
                &raw const local,
                1usize,
                &raw const remote,
                1usize,
                0usize,
            )
        };
        let vm_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if vm_rc >= 0 || vm_errno != libc::EPERM {
            return Err(format!(
                "expected process_vm_readv EPERM, got rc={vm_rc} errno={vm_errno}"
            ));
        }
        Ok(())
    });
}

#[test]
fn attack_writable_executable_mapping_fails_under_mdwe() {
    if !probe_mdwe_supported() {
        eprintln!("PR_SET_MDWE unsupported on this kernel (<6.3); graceful skip");
        return;
    }
    run_in_forked_child("mdwe_blocks_rwx_and_w_to_x", || {
        apply_mdwe().map_err(|e| format!("apply_mdwe failed with errno {e}"))?;

        // 1. Direct RWX anonymous mmap must fail with EACCES.
        let rwx = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if rwx != libc::MAP_FAILED {
            unsafe { libc::munmap(rwx, 4096) };
            return Err("RWX mmap unexpectedly succeeded under PR_SET_MDWE".to_string());
        }

        // 2. RW mmap followed by mprotect(PROT_READ | PROT_EXEC) must fail with EACCES.
        let rw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if rw == libc::MAP_FAILED {
            return Err("baseline RW mmap failed".to_string());
        }
        let mp = unsafe { libc::mprotect(rw, 4096, libc::PROT_READ | libc::PROT_EXEC) };
        unsafe { libc::munmap(rw, 4096) };
        if mp == 0 {
            return Err("mprotect W->X unexpectedly succeeded under PR_SET_MDWE".to_string());
        }
        Ok(())
    });
}

#[test]
fn attack_symlink_escape_fails_via_openat2() {
    if !probe_openat2_supported() {
        eprintln!("openat2 unsupported on this kernel (<5.6); graceful skip");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let vol_root = dir.path().join("vol");
    let outside = dir.path().join("outside-secret.txt");
    fs::create_dir_all(&vol_root).unwrap();
    fs::write(&outside, b"host-secret").unwrap();
    fs::write(vol_root.join("legit.txt"), b"ok").unwrap();
    symlink(&outside, vol_root.join("escape")).unwrap();

    // Legitimate file inside volume opens cleanly.
    let ok = openat2_beneath(&vol_root, Path::new("legit.txt"), libc::O_RDONLY as u64);
    assert!(ok.is_ok(), "legitimate file should open: {ok:?}");

    // Symlink escape must be rejected by RESOLVE_NO_SYMLINKS / RESOLVE_BENEATH.
    let sym = openat2_beneath(&vol_root, Path::new("escape"), libc::O_RDONLY as u64);
    assert!(sym.is_err(), "symlink escape must fail via openat2");

    // Parent directory traversal must be rejected by RESOLVE_BENEATH.
    let dotdot = openat2_beneath(
        &vol_root,
        Path::new("../outside-secret.txt"),
        libc::O_RDONLY as u64,
    );
    assert!(dotdot.is_err(), ".. escape must fail via openat2");
}

#[test]
fn attack_unprivileged_bpf_is_denied() {
    if !probe_seccomp_available() {
        eprintln!("seccomp unavailable on this kernel; skipping");
        return;
    }
    run_in_forked_child("bpf_syscall_denied", || {
        let report = apply_seccomp_profile(&SeccompProfile::for_workload());
        if !report.enforced {
            return Err(format!("seccomp not enforced: {:?}", report.reason));
        }
        let rc = unsafe { libc::syscall(libc::SYS_bpf, 0, std::ptr::null::<u8>(), 0) };
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if rc >= 0 || errno != libc::EPERM {
            return Err(format!("expected bpf() EPERM, got rc={rc} errno={errno}"));
        }
        Ok(())
    });
}

#[test]
fn attack_container_cannot_load_kernel_modules() {
    if !probe_seccomp_available() {
        eprintln!("seccomp unavailable on this kernel; skipping");
        return;
    }
    run_in_forked_child("kernel_module_load_denied", || {
        let report = apply_seccomp_profile(&SeccompProfile::for_workload());
        if !report.enforced {
            return Err(format!("seccomp not enforced: {:?}", report.reason));
        }
        let empty = c"";
        let rc1 = unsafe {
            libc::syscall(
                libc::SYS_init_module,
                std::ptr::null::<u8>(),
                0usize,
                empty.as_ptr(),
            )
        };
        let e1 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if rc1 >= 0 || e1 != libc::EPERM {
            return Err(format!(
                "expected init_module EPERM, got rc={rc1} errno={e1}"
            ));
        }
        let rc2 = unsafe { libc::syscall(libc::SYS_finit_module, -1, empty.as_ptr(), 0) };
        let e2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if rc2 >= 0 || e2 != libc::EPERM {
            return Err(format!(
                "expected finit_module EPERM, got rc={rc2} errno={e2}"
            ));
        }
        Ok(())
    });
}

#[test]
fn attack_landlock_blocks_unexpected_network_connect() {
    let abi = probe_landlock_abi_version();
    if abi < 4 {
        eprintln!("Landlock ABI v{abi} < 4 (TCP network rules need Linux 6.7+); graceful skip");
        return;
    }
    let allowed_listener = TcpListener::bind("127.0.0.1:0").expect("bind allowed");
    let denied_listener = TcpListener::bind("127.0.0.1:0").expect("bind denied");
    let allowed_port = allowed_listener.local_addr().unwrap().port();
    let denied_port = denied_listener.local_addr().unwrap().port();

    run_in_forked_child("landlock_blocks_unexpected_tcp_connect", || {
        let policy = LandlockPolicy::for_serve(std::env::temp_dir(), Vec::new(), Vec::new())
            .with_network_ports(vec![], vec![allowed_port]);
        let report = apply_landlock_sandbox(&policy);
        if !report.enforced {
            return Err(format!(
                "Landlock ABI v{} not enforced: {:?}",
                report.abi_version, report.fallback_reason
            ));
        }

        // Allowed port must succeed.
        if let Err(err) = std::net::TcpStream::connect(("127.0.0.1", allowed_port)) {
            return Err(format!(
                "expected allowed TCP port {allowed_port} to connect, got: {err}"
            ));
        }
        // Unexpected port must be blocked with EACCES.
        match std::net::TcpStream::connect(("127.0.0.1", denied_port)) {
            Ok(_) => Err(format!(
                "unexpected TCP connect to port {denied_port} was NOT blocked by Landlock"
            )),
            Err(err) if err.raw_os_error() == Some(libc::EACCES) => Ok(()),
            Err(err) => Err(format!(
                "expected EACCES on denied TCP port {denied_port}, got: {err}"
            )),
        }
    });
}

#[test]
fn kernel_security_inventory_probes_without_panicking() {
    let inv = KernelSecurityInventory::probe();
    assert!(!inv.kernel_release.is_empty());
    assert!(
        inv.checks.len() >= 20,
        "expected >= 20 kernel security checks, got {}",
        inv.checks.len()
    );
    let _eval = inv.evaluate_strict();
}
