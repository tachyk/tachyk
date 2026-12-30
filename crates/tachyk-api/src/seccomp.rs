//! Pure-Rust Linux Seccomp-BPF syscall filter profiles.
//!
//! Builds a classic BPF (`sock_filter` / `sock_fprog`) default-allow /
//! deny-dangerous-syscalls filter without external crates and installs it via
//! `prctl(PR_SET_NO_NEW_PRIVS, 1)` + `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)`.
//! Degrades gracefully on non-Linux hosts or kernels without seccomp support.

use std::sync::atomic::{AtomicBool, Ordering};

static SECCOMP_ENFORCED_SERVE: AtomicBool = AtomicBool::new(false);
static SECCOMP_ENFORCED_AGENT: AtomicBool = AtomicBool::new(false);

/// Returns whether Seccomp-BPF filtering is currently enforced for `tachyk serve`.
pub fn is_serve_seccomp_enforced() -> bool {
    SECCOMP_ENFORCED_SERVE.load(Ordering::Relaxed)
}

/// Returns whether Seccomp-BPF filtering is currently enforced for `tachyk agent`.
pub fn is_agent_seccomp_enforced() -> bool {
    SECCOMP_ENFORCED_AGENT.load(Ordering::Relaxed)
}

/// Marks Seccomp-BPF enforcement status for Prometheus metrics (`tachyk_seccomp_enforced`).
pub fn record_seccomp_enforced(component: &str, enforced: bool) {
    match component {
        "serve" => SECCOMP_ENFORCED_SERVE.store(enforced, Ordering::Relaxed),
        "agent" => SECCOMP_ENFORCED_AGENT.store(enforced, Ordering::Relaxed),
        _ => {}
    }
}

/// Action taken by the Seccomp-BPF filter when a denied syscall is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompAction {
    /// Reject the syscall with the given positive errno (e.g. `EPERM`).
    Errno(u16),
    /// Immediately terminate the offending process (`SECCOMP_RET_KILL_PROCESS`).
    KillProcess,
}

impl Default for SeccompAction {
    fn default() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Errno(libc::EPERM as u16)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::Errno(1)
        }
    }
}

/// Syscall denylist profile compiled into a classic BPF seccomp filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompProfile {
    pub name: &'static str,
    pub denied_syscalls: Vec<u32>,
    pub action: SeccompAction,
}

/// Outcome of attempting to install a Seccomp-BPF profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompEnforcementReport {
    pub supported: bool,
    pub enforced: bool,
    pub profile: &'static str,
    pub blocked_syscalls: usize,
    pub reason: Option<String>,
}

/// Probes whether the running kernel supports `SECCOMP_MODE_FILTER`.
/// Probes whether the running kernel supports `SECCOMP_RET_USER_NOTIF` (Linux 5.0+).
pub fn probe_seccomp_user_notif() -> bool {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;
        const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
        let action: u32 = SECCOMP_RET_USER_NOTIF;
        // SAFETY: SECCOMP_GET_ACTION_AVAIL reads a u32 action code without mutating process state.
        unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_GET_ACTION_AVAIL,
                0u32,
                (&raw const action).cast::<libc::c_void>(),
            ) == 0
        }
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        false
    }
}

pub fn probe_seccomp_available() -> bool {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        // PR_GET_SECCOMP returns 0 (disabled) or 2 (filter mode active), or -1 on unsupported kernels.
        // SAFETY: PR_GET_SECCOMP takes no pointer arguments.
        unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) >= 0 }
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        false
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn serve_denied_syscalls() -> Vec<u32> {
    let list: &[libc::c_long] = &[
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_reboot,
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_userfaultfd,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_acct,
        libc::SYS_syslog,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
    ];
    list.iter().map(|&nr| nr as u32).collect()
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn serve_denied_syscalls() -> Vec<u32> {
    Vec::new()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn workload_extra_denied_syscalls() -> Vec<u32> {
    let list: &[libc::c_long] = &[
        libc::SYS_perf_event_open,
        libc::SYS_open_by_handle_at,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ];
    list.iter().map(|&nr| nr as u32).collect()
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn workload_extra_denied_syscalls() -> Vec<u32> {
    Vec::new()
}

impl SeccompProfile {
    /// Default-allow / deny-dangerous-syscalls profile for `tachyk serve`.
    /// Blocks kernel-module loading, `kexec`, `reboot`, `ptrace`, `bpf`,
    /// `userfaultfd`, `mount`/`umount2`, namespace escape, and keyring syscalls.
    pub fn for_serve() -> Self {
        Self {
            name: "serve-default",
            denied_syscalls: serve_denied_syscalls(),
            action: SeccompAction::default(),
        }
    }

    /// Hardened `tachyk serve` profile that also blocks `io_uring_*` syscalls
    /// when `io_uring` is disabled (default secure posture).
    pub fn for_serve_no_io_uring() -> Self {
        let mut denied = serve_denied_syscalls();
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            denied.extend([
                libc::SYS_io_uring_setup as u32,
                libc::SYS_io_uring_enter as u32,
                libc::SYS_io_uring_register as u32,
            ]);
        }
        Self {
            name: "serve-no-io-uring",
            denied_syscalls: denied,
            action: SeccompAction::default(),
        }
    }

    /// Stricter profile for untrusted container workloads.
    pub fn for_workload() -> Self {
        let mut denied = serve_denied_syscalls();
        denied.extend(workload_extra_denied_syscalls());
        Self {
            name: "workload-default",
            denied_syscalls: denied,
            action: SeccompAction::default(),
        }
    }

    /// Builds a custom denylist profile with an explicit action.
    pub fn custom(name: &'static str, denied_syscalls: Vec<u32>, action: SeccompAction) -> Self {
        Self {
            name,
            denied_syscalls,
            action,
        }
    }
}

/// Classic BPF instruction (`struct sock_filter` in `<linux/filter.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD: u16 = 0x00;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "x86_64")]
const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const EXPECTED_AUDIT_ARCH: u32 = 0;

/// Compiles a `SeccompProfile` into a classic BPF instruction sequence.
pub fn compile_bpf_program(profile: &SeccompProfile) -> Vec<SockFilter> {
    let deny_ret = match profile.action {
        SeccompAction::Errno(e) => SECCOMP_RET_ERRNO | u32::from(e),
        SeccompAction::KillProcess => SECCOMP_RET_KILL_PROCESS,
    };

    let mut unique = Vec::with_capacity(profile.denied_syscalls.len());
    for &nr in &profile.denied_syscalls {
        if !unique.contains(&nr) {
            unique.push(nr);
        }
    }

    let n = unique.len();
    let mut prog = Vec::with_capacity(6 + n);

    // 0: load seccomp_data.arch
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: OFFSET_ARCH,
    });
    // 1: if arch == EXPECTED_AUDIT_ARCH jump over kill instruction
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: EXPECTED_AUDIT_ARCH,
    });
    // 2: arch mismatch -> kill process
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    // 3: load seccomp_data.nr
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: OFFSET_NR,
    });

    // 4..4+n: compare against each denied syscall; on match jump to deny at index 4+n+1.
    for (i, &nr) in unique.iter().enumerate() {
        let jump_to_deny = (n - i) as u8;
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: jump_to_deny,
            jf: 0,
            k: nr,
        });
    }

    // 4+n: default allow
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    // 5+n: deny action
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: deny_ret,
    });

    prog
}

/// Installs a pre-compiled Seccomp-BPF program using only async-signal-safe
/// `prctl(2)` syscalls (zero heap allocations). Safe to call inside `Command::pre_exec`.
///
/// # Safety
/// Caller must ensure `insns` is a valid classic BPF filter program for the
/// current architecture (e.g. produced by `compile_bpf_program`).
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub unsafe fn install_precompiled_seccomp_bpf(insns: &[SockFilter]) -> Result<(), i32> {
    let Ok(len) = u16::try_from(insns.len()) else {
        return Err(libc::EINVAL);
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EPERM));
    }
    let fprog = SockFprog {
        len,
        filter: insns.as_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const fprog,
            0,
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EPERM))
    }
}

/// Non-Linux / unsupported-architecture stub for `install_precompiled_seccomp_bpf`.
///
/// # Safety
/// Mirrors the Linux signature for cross-platform callers.
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub unsafe fn install_precompiled_seccomp_bpf(_insns: &[SockFilter]) -> Result<(), i32> {
    Err(libc::ENOSYS)
}

/// Applies the given Seccomp-BPF profile to the calling thread/process.
///
/// Sets `PR_SET_NO_NEW_PRIVS` first so unprivileged processes can install
/// seccomp filters without `CAP_SYS_ADMIN`. Never panics when unsupported.
pub fn apply_seccomp_profile(profile: &SeccompProfile) -> SeccompEnforcementReport {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        if !probe_seccomp_available() {
            return SeccompEnforcementReport {
                supported: false,
                enforced: false,
                profile: profile.name,
                blocked_syscalls: 0,
                reason: Some("kernel does not support SECCOMP_MODE_FILTER".to_string()),
            };
        }

        if profile.denied_syscalls.len() > 200 {
            return SeccompEnforcementReport {
                supported: true,
                enforced: false,
                profile: profile.name,
                blocked_syscalls: 0,
                reason: Some("profile exceeds classic BPF single-jump limit (200)".to_string()),
            };
        }

        let prog_insns = compile_bpf_program(profile);
        let Ok(len) = u16::try_from(prog_insns.len()) else {
            return SeccompEnforcementReport {
                supported: true,
                enforced: false,
                profile: profile.name,
                blocked_syscalls: 0,
                reason: Some("BPF program length exceeds u16::MAX".to_string()),
            };
        };

        // SAFETY: PR_SET_NO_NEW_PRIVS takes scalar arguments only.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            let err = std::io::Error::last_os_error();
            return SeccompEnforcementReport {
                supported: true,
                enforced: false,
                profile: profile.name,
                blocked_syscalls: 0,
                reason: Some(format!("PR_SET_NO_NEW_PRIVS failed: {err}")),
            };
        }

        let fprog = SockFprog {
            len,
            filter: prog_insns.as_ptr(),
        };

        // SAFETY: `fprog` points to `prog_insns` which stays alive for the duration of `prctl`.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const fprog,
                0,
                0,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return SeccompEnforcementReport {
                supported: true,
                enforced: false,
                profile: profile.name,
                blocked_syscalls: 0,
                reason: Some(format!("PR_SET_SECCOMP failed: {err}")),
            };
        }

        SeccompEnforcementReport {
            supported: true,
            enforced: true,
            profile: profile.name,
            blocked_syscalls: profile.denied_syscalls.len(),
            reason: None,
        }
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        SeccompEnforcementReport {
            supported: false,
            enforced: false,
            profile: profile.name,
            blocked_syscalls: 0,
            reason: Some("seccomp-bpf is only supported on Linux x86_64/aarch64".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_bpf_program_has_expected_structure_and_deduplicates() {
        let profile = SeccompProfile::custom("test", vec![10, 20, 10], SeccompAction::Errno(1));
        let insns = compile_bpf_program(&profile);
        assert_eq!(insns.len(), 8);
        assert_eq!(insns[0].k, OFFSET_ARCH);
        assert_eq!(insns[3].k, OFFSET_NR);
        assert_eq!(insns[4].k, 10);
        assert_eq!(insns[4].jt, 2);
        assert_eq!(insns[5].k, 20);
        assert_eq!(insns[5].jt, 1);
        assert_eq!(insns[6].k, SECCOMP_RET_ALLOW);
        assert_eq!(insns[7].k, SECCOMP_RET_ERRNO | 1);
    }

    #[test]
    fn serve_and_workload_profiles_are_non_empty_on_linux() {
        let serve = SeccompProfile::for_serve();
        let workload = SeccompProfile::for_workload();
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            assert!(!serve.denied_syscalls.is_empty());
            assert!(workload.denied_syscalls.len() > serve.denied_syscalls.len());
            assert!(probe_seccomp_available());
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            assert!(serve.denied_syscalls.is_empty());
            assert!(workload.denied_syscalls.is_empty());
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn seccomp_live_forked_process_blocks_denied_syscall_with_eperm_and_allows_others() {
        assert!(
            probe_seccomp_available(),
            "Linux test host must support SECCOMP_MODE_FILTER"
        );

        // SAFETY: child immediately installs seccomp, invokes raw syscalls, and calls _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            // 1) Prove unambiguously with SYS_getppid (always succeeds unprivileged)
            //    that our BPF filter intercepts it and returns EPERM.
            let before = unsafe { libc::syscall(libc::SYS_getppid) };
            if before <= 0 {
                unsafe { libc::_exit(10) };
            }

            let custom = SeccompProfile::custom(
                "test-block-getppid",
                vec![libc::SYS_getppid as u32],
                SeccompAction::Errno(libc::EPERM as u16),
            );
            let r1 = apply_seccomp_profile(&custom);
            if !r1.enforced {
                unsafe { libc::_exit(11) };
            }

            let blocked_rc = unsafe { libc::syscall(libc::SYS_getppid) };
            let blocked_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if blocked_rc != -1 || blocked_errno != libc::EPERM {
                unsafe { libc::_exit(12) };
            }

            // 2) Stack the production serve profile and verify allowed syscalls still work
            //    while dangerous syscalls (SYS_kexec_load, SYS_userfaultfd) return EPERM.
            let serve = SeccompProfile::for_serve();
            let r2 = apply_seccomp_profile(&serve);
            if !r2.enforced {
                unsafe { libc::_exit(13) };
            }

            let my_pid = unsafe { libc::syscall(libc::SYS_getpid) };
            if my_pid <= 0 {
                unsafe { libc::_exit(14) };
            }

            let kexec_rc = unsafe { libc::syscall(libc::SYS_kexec_load, 0, 0, 0, 0) };
            let kexec_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if kexec_rc != -1 || kexec_errno != libc::EPERM {
                unsafe { libc::_exit(15) };
            }

            let uffd_rc = unsafe { libc::syscall(libc::SYS_userfaultfd, 0) };
            let uffd_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if uffd_rc != -1 || uffd_errno != libc::EPERM {
                unsafe { libc::_exit(16) };
            }

            unsafe { libc::_exit(0) };
        }

        let mut status: libc::c_int = 0;
        // SAFETY: waiting on our forked child pid.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(waited, pid);
        assert!(
            libc::WIFEXITED(status),
            "child did not exit cleanly: status={status}"
        );
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "seccomp child check failed with exit code {}",
            libc::WEXITSTATUS(status)
        );
    }
}
