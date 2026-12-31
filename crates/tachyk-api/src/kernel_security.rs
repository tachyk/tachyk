//! Pure-Rust Linux kernel security feature detection, enforcement, and hardening.
//!
//! Probes and enforces modern Linux kernel security features with graceful runtime
//! degradation on older kernels or unprivileged containers, plus a `--strict-kernel`
//! policy gate that refuses startup when required host protections are absent.

use serde::Serialize;
use std::fs;
use std::path::Path;

/// Lifecycle status of a probed Linux kernel security feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FeatureStatus {
    /// Actively enforced by the kernel or process.
    Enforced,
    /// Supported by the running kernel and ready to use.
    Available,
    /// Supported by the kernel but not configured to the recommended value.
    NotConfigured,
    /// Not supported by the running kernel or platform.
    Unsupported,
}

/// One row in the runtime Linux kernel security inventory.
#[derive(Debug, Clone, Serialize)]
pub struct KernelFeatureCheck {
    pub id: &'static str,
    pub category: &'static str,
    pub min_kernel: &'static str,
    pub status: FeatureStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Status of x86_64 CET Shadow Stack support for the current process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShadowStackStatus {
    Enabled,
    SupportedDisabled,
    Unsupported,
}

/// Result of attempting to apply one kernel hardening sysctl.
#[derive(Debug, Clone, Serialize)]
pub struct SysctlApplyResult {
    pub key: &'static str,
    pub target_value: &'static str,
    pub applied: bool,
    pub detail: String,
}

/// Outcome of evaluating `--strict-kernel` requirements against the live host.
#[derive(Debug, Clone, Serialize)]
pub struct StrictKernelEvaluation {
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Full runtime inventory of Linux kernel security features on this host.
#[derive(Debug, Clone, Serialize)]
pub struct KernelSecurityInventory {
    pub kernel_release: String,
    pub checks: Vec<KernelFeatureCheck>,
}

/// Desired KSPP / Kubernetes-compatible kernel hardening sysctls.
pub struct KernelSysctlSpec {
    pub key: &'static str,
    pub proc_path: &'static str,
    pub recommended: &'static str,
    pub min_kernel: &'static str,
    pub strict_required: bool,
    pub validator: fn(&str) -> bool,
    pub remediation: &'static str,
}

fn eq_val(actual: &str, expected: &str) -> bool {
    actual.trim() == expected
}

fn ge_i64(actual: &str, min: i64) -> bool {
    actual.trim().parse::<i64>().is_ok_and(|v| v >= min)
}

/// KSPP-aligned kernel hardening sysctls that remain compatible with Kubernetes
/// networking (CNI, `ip_forward=1`, WireGuard/VXLAN asymmetric routing via `rp_filter` 1 or 2).
pub const KERNEL_HARDENING_SYSCTLS: &[KernelSysctlSpec] = &[
    KernelSysctlSpec {
        key: "kernel.kptr_restrict",
        proc_path: "/proc/sys/kernel/kptr_restrict",
        recommended: "2",
        min_kernel: "2.6.38",
        strict_required: true,
        validator: |v| ge_i64(v, 1),
        remediation: "sysctl -w kernel.kptr_restrict=2",
    },
    KernelSysctlSpec {
        key: "kernel.dmesg_restrict",
        proc_path: "/proc/sys/kernel/dmesg_restrict",
        recommended: "1",
        min_kernel: "2.6.37",
        strict_required: true,
        validator: |v| eq_val(v, "1"),
        remediation: "sysctl -w kernel.dmesg_restrict=1",
    },
    KernelSysctlSpec {
        key: "kernel.unprivileged_bpf_disabled",
        proc_path: "/proc/sys/kernel/unprivileged_bpf_disabled",
        recommended: "2",
        min_kernel: "4.4",
        strict_required: true,
        validator: |v| ge_i64(v, 1),
        remediation: "sysctl -w kernel.unprivileged_bpf_disabled=2",
    },
    KernelSysctlSpec {
        key: "net.core.bpf_jit_harden",
        proc_path: "/proc/sys/net/core/bpf_jit_harden",
        recommended: "2",
        min_kernel: "4.7",
        strict_required: false,
        validator: |v| eq_val(v, "2"),
        remediation: "sysctl -w net.core.bpf_jit_harden=2",
    },
    KernelSysctlSpec {
        key: "kernel.perf_event_paranoid",
        proc_path: "/proc/sys/kernel/perf_event_paranoid",
        recommended: "3",
        min_kernel: "2.6.31",
        strict_required: false,
        validator: |v| ge_i64(v, 2),
        remediation: "sysctl -w kernel.perf_event_paranoid=3",
    },
    KernelSysctlSpec {
        key: "kernel.kexec_load_disabled",
        proc_path: "/proc/sys/kernel/kexec_load_disabled",
        recommended: "1",
        min_kernel: "3.17",
        strict_required: false,
        validator: |v| eq_val(v, "1"),
        remediation: "sysctl -w kernel.kexec_load_disabled=1",
    },
    KernelSysctlSpec {
        key: "kernel.yama.ptrace_scope",
        proc_path: "/proc/sys/kernel/yama/ptrace_scope",
        recommended: "2",
        min_kernel: "3.4",
        strict_required: true,
        validator: |v| ge_i64(v, 1),
        remediation: "sysctl -w kernel.yama.ptrace_scope=2",
    },
    KernelSysctlSpec {
        key: "fs.protected_symlinks",
        proc_path: "/proc/sys/fs/protected_symlinks",
        recommended: "1",
        min_kernel: "3.6",
        strict_required: true,
        validator: |v| eq_val(v, "1"),
        remediation: "sysctl -w fs.protected_symlinks=1",
    },
    KernelSysctlSpec {
        key: "fs.protected_hardlinks",
        proc_path: "/proc/sys/fs/protected_hardlinks",
        recommended: "1",
        min_kernel: "3.6",
        strict_required: true,
        validator: |v| eq_val(v, "1"),
        remediation: "sysctl -w fs.protected_hardlinks=1",
    },
    KernelSysctlSpec {
        key: "fs.protected_fifos",
        proc_path: "/proc/sys/fs/protected_fifos",
        recommended: "2",
        min_kernel: "4.19",
        strict_required: false,
        validator: |v| ge_i64(v, 1),
        remediation: "sysctl -w fs.protected_fifos=2",
    },
    KernelSysctlSpec {
        key: "fs.protected_regular",
        proc_path: "/proc/sys/fs/protected_regular",
        recommended: "2",
        min_kernel: "4.19",
        strict_required: false,
        validator: |v| ge_i64(v, 1),
        remediation: "sysctl -w fs.protected_regular=2",
    },
    KernelSysctlSpec {
        key: "vm.unprivileged_userfaultfd",
        proc_path: "/proc/sys/vm/unprivileged_userfaultfd",
        recommended: "0",
        min_kernel: "5.2",
        strict_required: false,
        validator: |v| eq_val(v, "0"),
        remediation: "sysctl -w vm.unprivileged_userfaultfd=0",
    },
    KernelSysctlSpec {
        key: "kernel.io_uring_disabled",
        proc_path: "/proc/sys/kernel/io_uring_disabled",
        recommended: "2",
        min_kernel: "6.6",
        strict_required: false,
        validator: |v| ge_i64(v, 1),
        remediation: "sysctl -w kernel.io_uring_disabled=2 (disable io_uring attack surface unless explicitly required)",
    },
    KernelSysctlSpec {
        key: "net.ipv4.conf.all.rp_filter",
        proc_path: "/proc/sys/net/ipv4/conf/all/rp_filter",
        recommended: "2",
        min_kernel: "2.6.31",
        strict_required: false,
        // Both strict (1) and loose (2, required for asymmetric K8s CNI/WireGuard routing) pass.
        validator: |v| eq_val(v, "1") || eq_val(v, "2"),
        remediation: "sysctl -w net.ipv4.conf.all.rp_filter=2 (or 1 when routing is symmetric)",
    },
];

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

// ---------------------------------------------------------------------------
// Process hardening primitives (Linux syscalls / prctl)
// ---------------------------------------------------------------------------

/// Sets `PR_SET_NO_NEW_PRIVS` on the calling thread (Linux 3.5+).
pub fn apply_no_new_privs() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_NO_NEW_PRIVS takes scalar arguments only.
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Probes whether `PR_GET_NO_NEW_PRIVS` is active on the calling thread.
pub fn probe_no_new_privs() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_GET_NO_NEW_PRIVS takes no pointers.
        let rc = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        if rc < 0 { None } else { Some(rc == 1) }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
const PR_SET_MDWE: libc::c_int = 65;
#[cfg(target_os = "linux")]
const PR_GET_MDWE: libc::c_int = 66;
#[cfg(target_os = "linux")]
const PR_MDWE_REFUSE_EXEC_GAIN: libc::c_ulong = 1 << 0;

/// Probes whether the running Linux kernel supports `PR_SET_MDWE` (Linux 6.3+).
pub fn probe_mdwe_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_GET_MDWE takes no pointer arguments and returns >= 0 when supported.
        unsafe { libc::prctl(PR_GET_MDWE, 0, 0, 0, 0) >= 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Enables Linux Memory-Deny-Write-Execute (`PR_SET_MDWE` with `PR_MDWE_REFUSE_EXEC_GAIN`,
/// Linux 6.3+). Once enabled, `mmap(PROT_WRITE|PROT_EXEC)` and `mprotect` adding `PROT_EXEC`
/// to writable or non-executable mappings fail with `EACCES`.
pub fn apply_mdwe() -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_MDWE is an async-signal-safe prctl with scalar flags.
        let rc = unsafe { libc::prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOSYS))
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(38) // ENOSYS
    }
}

/// Probes x86_64 CET user-space Shadow Stack support (`arch_prctl(ARCH_SHSTK_STATUS)`, Linux 6.6+).
pub fn probe_shadow_stack() -> ShadowStackStatus {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        const ARCH_SHSTK_STATUS: libc::c_int = 0x5005;
        const ARCH_SHSTK_SHSTK: u64 = 1 << 0;
        let mut features: u64 = 0;
        // SAFETY: `features` is a valid writable u64 pointer for ARCH_SHSTK_STATUS.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_arch_prctl,
                ARCH_SHSTK_STATUS,
                (&raw mut features).cast::<libc::c_void>(),
            )
        };
        if rc == 0 {
            if (features & ARCH_SHSTK_SHSTK) != 0 {
                ShadowStackStatus::Enabled
            } else {
                ShadowStackStatus::SupportedDisabled
            }
        } else {
            ShadowStackStatus::Unsupported
        }
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        ShadowStackStatus::Unsupported
    }
}

/// Best-effort opt-in to x86_64 CET Shadow Stack (`ARCH_SHSTK_ENABLE`, Linux 6.6+).
pub fn try_enable_shadow_stack() -> Result<(), i32> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        const ARCH_SHSTK_ENABLE: libc::c_int = 0x5001;
        const ARCH_SHSTK_SHSTK: libc::c_ulong = 1 << 0;
        // SAFETY: ARCH_SHSTK_ENABLE takes a scalar bitmask.
        let rc =
            unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SHSTK_ENABLE, ARCH_SHSTK_SHSTK) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOSYS))
        }
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        Err(38)
    }
}

/// Drops all Linux capabilities including ambient capabilities, locks securebits
/// (`NOROOT`, `NO_SETUID_FIXUP`, `KEEP_CAPS_LOCKED`), clears the capability bounding set,
/// and zeroes effective/permitted/inheritable capability sets via `capset(2)`.
///
/// Async-signal-safe: safe to call in a `pre_exec` hook or at daemon startup after
/// binding privileged ports.
///
/// # Safety
/// Must be called on a Linux thread where mutating process capability sets and
/// securebits via `prctl(2)` and `capset(2)` is permitted.
#[cfg(target_os = "linux")]
pub unsafe fn drop_all_capabilities_including_ambient(keep_net_bind_service: bool) {
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
    const PR_SET_SECUREBITS: libc::c_int = 28;
    // SECBIT_NOROOT | SECBIT_NOROOT_LOCKED | SECBIT_NO_SETUID_FIXUP |
    // SECBIT_NO_SETUID_FIXUP_LOCKED | SECBIT_KEEP_CAPS_LOCKED
    const LOCKED_SECUREBITS: libc::c_ulong = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5);
    const CAP_NET_BIND_SERVICE: libc::c_ulong = 10;
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    // SAFETY: All prctl and capset calls below are async-signal-safe and use stack structs.
    unsafe {
        let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        let _ = libc::prctl(PR_SET_SECUREBITS, LOCKED_SECUREBITS, 0, 0, 0);
        for cap in 0..=40u64 {
            if keep_net_bind_service && cap == CAP_NET_BIND_SERVICE {
                continue;
            }
            let _ = libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
        }

        let header = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let keep_mask = if keep_net_bind_service {
            1u32 << CAP_NET_BIND_SERVICE
        } else {
            0
        };
        let data = [
            CapUserData {
                effective: keep_mask,
                permitted: keep_mask,
                inheritable: 0,
            },
            CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        let _ = libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr());
    }
}

// ---------------------------------------------------------------------------
// openat2(2) safe path resolution (Linux 5.6+)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;

/// Probes whether the running Linux kernel supports `openat2(2)` (Linux 5.6+).
pub fn probe_openat2_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        let how = OpenHow {
            flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        };
        let dot = c".";
        // SAFETY: Valid AT_FDCWD, C string, and OpenHow struct matching kernel ABI.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                libc::AT_FDCWD,
                dot.as_ptr(),
                (&raw const how).cast::<libc::c_void>(),
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd >= 0 {
            // SAFETY: Valid fd opened above.
            unsafe {
                libc::close(fd as libc::c_int);
            }
            true
        } else {
            let err = std::io::Error::last_os_error().raw_os_error();
            err != Some(libc::ENOSYS)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Safely opens `rel_path` strictly beneath `root_dir` using Linux `openat2(2)` with
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` and `O_CLOEXEC`.
///
/// Prevents TOCTOU symlink escapes (CVE-2017-1002101 / CVE-2021-25741) inside volume
/// `subPath` mounts and bundle extractions.
#[cfg(target_os = "linux")]
pub fn openat2_beneath(
    root_dir: &Path,
    rel_path: &Path,
    extra_flags: u64,
) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let c_root = CString::new(root_dir.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "root path contains NUL")
    })?;
    let c_rel = CString::new(rel_path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "relative path contains NUL",
        )
    })?;

    // SAFETY: c_root is a valid NUL-terminated path.
    let dir_fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let how = OpenHow {
        flags: (libc::O_CLOEXEC as u64) | extra_flags,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };

    // SAFETY: dir_fd is a valid directory fd, c_rel is NUL-terminated, and how matches open_how.
    let target_fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir_fd,
            c_rel.as_ptr(),
            (&raw const how).cast::<libc::c_void>(),
            std::mem::size_of::<OpenHow>(),
        )
    };
    // SAFETY: dir_fd is closed unconditionally after openat2.
    unsafe {
        libc::close(dir_fd);
    }

    if target_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: target_fd is a newly opened, owned file descriptor.
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(target_fd as libc::c_int) })
}

/// Applies KSPP and Kubernetes-compatible kernel hardening sysctls to `/proc/sys`.
/// Requires `CAP_SYS_ADMIN` / root; failures are reported per sysctl rather than aborting.
pub fn apply_kernel_hardening_sysctls(disable_io_uring: bool) -> Vec<SysctlApplyResult> {
    let mut results = Vec::with_capacity(KERNEL_HARDENING_SYSCTLS.len());
    for spec in KERNEL_HARDENING_SYSCTLS {
        if spec.key == "kernel.io_uring_disabled" && !disable_io_uring {
            results.push(SysctlApplyResult {
                key: spec.key,
                target_value: "0",
                applied: false,
                detail: "skipped (io_uring explicitly enabled)".to_string(),
            });
            continue;
        }
        if !Path::new(spec.proc_path).exists() {
            results.push(SysctlApplyResult {
                key: spec.key,
                target_value: spec.recommended,
                applied: false,
                detail: format!("sysctl not present on kernel (min {})", spec.min_kernel),
            });
            continue;
        }
        if let Some(cur) = read_trim(spec.proc_path)
            && (spec.validator)(&cur)
        {
            results.push(SysctlApplyResult {
                key: spec.key,
                target_value: spec.recommended,
                applied: true,
                detail: format!("already compliant ({cur})"),
            });
            continue;
        }
        match fs::write(spec.proc_path, format!("{}\n", spec.recommended)) {
            Ok(()) => results.push(SysctlApplyResult {
                key: spec.key,
                target_value: spec.recommended,
                applied: true,
                detail: format!("set to {}", spec.recommended),
            }),
            Err(err) => results.push(SysctlApplyResult {
                key: spec.key,
                target_value: spec.recommended,
                applied: false,
                detail: format!("failed to write {}: {err}", spec.proc_path),
            }),
        }
    }
    results
}

// ---------------------------------------------------------------------------
// Unified Runtime Inventory & --strict-kernel Evaluation
// ---------------------------------------------------------------------------

impl KernelSecurityInventory {
    /// Probes all Linux kernel security subsystems on the running host.
    /// Read-only and unprivileged-safe: never mutates kernel or process state.
    pub fn probe() -> Self {
        let kernel_release =
            read_trim("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".to_string());
        let lsm_raw = read_trim("/sys/kernel/security/lsm").unwrap_or_default();
        let lsms: Vec<&str> = lsm_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let has_lsm = |name: &str| lsms.contains(&name);

        let mut checks = Vec::new();

        // 1. LSMs
        let ll_abi = crate::probe_landlock_abi_version();
        checks.push(KernelFeatureCheck {
            id: "lsm.landlock",
            category: "lsm",
            min_kernel: "5.13 (v4 net: 6.7, v6 IPC: 6.12)",
            status: if ll_abi > 0 {
                FeatureStatus::Available
            } else {
                FeatureStatus::Unsupported
            },
            summary: if ll_abi > 0 {
                format!(
                    "Landlock ABI v{ll_abi} (fs=yes, net_tcp={}, ipc_scope={})",
                    if ll_abi >= 4 { "yes" } else { "no" },
                    if ll_abi >= 6 { "yes" } else { "no" }
                )
            } else {
                "Landlock LSM unavailable".to_string()
            },
            remediation: if ll_abi == 0 {
                Some("boot a Linux 5.13+ kernel with landlock in lsm=".to_string())
            } else if ll_abi < 6 {
                Some(
                    "upgrade to Linux 6.7+ for TCP network rules (ABI v4) and 6.12+ for IPC scoping (ABI v6)"
                        .to_string(),
                )
            } else {
                None
            },
        });

        let seccomp_ok = crate::probe_seccomp_available();
        let seccomp_unotif = crate::probe_seccomp_user_notif();
        checks.push(KernelFeatureCheck {
            id: "lsm.seccomp",
            category: "lsm",
            min_kernel: "3.5 (user_notif: 5.0)",
            status: if seccomp_ok {
                FeatureStatus::Available
            } else {
                FeatureStatus::Unsupported
            },
            summary: if seccomp_ok {
                format!(
                    "Seccomp-BPF available (user_notif={})",
                    if seccomp_unotif { "yes" } else { "no" }
                )
            } else {
                "Seccomp-BPF unavailable".to_string()
            },
            remediation: (!seccomp_ok).then(|| "enable CONFIG_SECCOMP_FILTER".to_string()),
        });

        checks.push(KernelFeatureCheck {
            id: "lsm.bpf",
            category: "lsm",
            min_kernel: "5.7",
            status: if has_lsm("bpf") {
                FeatureStatus::Available
            } else {
                FeatureStatus::NotConfigured
            },
            summary: if has_lsm("bpf") {
                "BPF-LSM active in /sys/kernel/security/lsm".to_string()
            } else {
                format!("BPF-LSM not listed in lsm= ({lsm_raw})")
            },
            remediation: (!has_lsm("bpf"))
                .then(|| "add bpf to kernel lsm= boot parameter (CONFIG_BPF_LSM=y)".to_string()),
        });

        let apparmor_on = read_trim("/sys/module/apparmor/parameters/enabled")
            .is_some_and(|v| v.eq_ignore_ascii_case("y") || v == "1");
        let selinux_enforce = read_trim("/sys/fs/selinux/enforce");
        checks.push(KernelFeatureCheck {
            id: "lsm.mac",
            category: "lsm",
            min_kernel: "2.6.36",
            status: if apparmor_on || selinux_enforce.as_deref() == Some("1") {
                FeatureStatus::Enforced
            } else if has_lsm("apparmor") || has_lsm("selinux") {
                FeatureStatus::NotConfigured
            } else {
                FeatureStatus::Unsupported
            },
            summary: if apparmor_on {
                "AppArmor MAC enabled".to_string()
            } else if let Some(ref mode) = selinux_enforce {
                format!(
                    "SELinux {}",
                    if mode == "1" {
                        "enforcing"
                    } else {
                        "permissive"
                    }
                )
            } else {
                "Neither AppArmor nor SELinux active".to_string()
            },
            remediation: (!(apparmor_on || selinux_enforce.as_deref() == Some("1")))
                .then(|| "enable AppArmor or SELinux in enforcing mode".to_string()),
        });

        let ipe_active = has_lsm("ipe") || Path::new("/sys/kernel/security/ipe").exists();
        checks.push(KernelFeatureCheck {
            id: "lsm.ipe",
            category: "lsm",
            min_kernel: "6.12",
            status: if ipe_active {
                FeatureStatus::Available
            } else {
                FeatureStatus::Unsupported
            },
            summary: if ipe_active {
                "IPE (Integrity Policy Enforcement) active".to_string()
            } else {
                "IPE LSM not active (requires Linux 6.12+ with CONFIG_SECURITY_IPE=y)".to_string()
            },
            remediation: (!ipe_active)
                .then(|| "use Linux 6.12+ with CONFIG_SECURITY_IPE=y and lsm=...,ipe".to_string()),
        });

        let lockdown = read_trim("/sys/kernel/security/lockdown");
        let lockdown_mode = lockdown.as_deref().and_then(|s| {
            let start = s.find('[')?;
            let end = s[start + 1..].find(']')?;
            Some(&s[start + 1..start + 1 + end])
        });
        checks.push(KernelFeatureCheck {
            id: "lsm.lockdown",
            category: "lsm",
            min_kernel: "5.4",
            status: match lockdown_mode {
                Some("integrity" | "confidentiality") => FeatureStatus::Enforced,
                Some(_) => FeatureStatus::NotConfigured,
                None => FeatureStatus::Unsupported,
            },
            summary: match lockdown_mode {
                Some(m) => format!("Kernel Lockdown mode: {m}"),
                None => "Kernel Lockdown interface unavailable".to_string(),
            },
            remediation: (!matches!(lockdown_mode, Some("integrity" | "confidentiality")))
                .then(|| "boot with lockdown=integrity or lockdown=confidentiality".to_string()),
        });

        // 2. Process hardening
        let mdwe_ok = probe_mdwe_supported();
        checks.push(KernelFeatureCheck {
            id: "proc.mdwe",
            category: "process",
            min_kernel: "6.3",
            status: if mdwe_ok {
                FeatureStatus::Available
            } else {
                FeatureStatus::Unsupported
            },
            summary: if mdwe_ok {
                "PR_SET_MDWE (Memory-Deny-Write-Execute) supported".to_string()
            } else {
                "PR_SET_MDWE unsupported (requires Linux 6.3+)".to_string()
            },
            remediation: (!mdwe_ok)
                .then(|| "upgrade to Linux 6.3+ for PR_SET_MDWE W^X enforcement".to_string()),
        });

        let shstk = probe_shadow_stack();
        checks.push(KernelFeatureCheck {
            id: "proc.shadow_stack",
            category: "process",
            min_kernel: "6.6",
            status: match shstk {
                ShadowStackStatus::Enabled => FeatureStatus::Enforced,
                ShadowStackStatus::SupportedDisabled => FeatureStatus::Available,
                ShadowStackStatus::Unsupported => FeatureStatus::Unsupported,
            },
            summary: match shstk {
                ShadowStackStatus::Enabled => "x86_64 CET Shadow Stack active".to_string(),
                ShadowStackStatus::SupportedDisabled => {
                    "x86_64 CET Shadow Stack supported by CPU/kernel".to_string()
                }
                ShadowStackStatus::Unsupported => {
                    "CET Shadow Stack unavailable on this CPU/kernel".to_string()
                }
            },
            remediation: (shstk == ShadowStackStatus::Unsupported)
                .then(|| "requires CET-capable x86_64 CPU and Linux 6.6+ with CONFIG_X86_USER_SHADOW_STACK=y".to_string()),
        });

        let openat2_ok = probe_openat2_supported();
        checks.push(KernelFeatureCheck {
            id: "proc.openat2",
            category: "process",
            min_kernel: "5.6",
            status: if openat2_ok {
                FeatureStatus::Available
            } else {
                FeatureStatus::Unsupported
            },
            summary: if openat2_ok {
                "openat2(2) RESOLVE_BENEATH/NO_SYMLINKS supported".to_string()
            } else {
                "openat2(2) unavailable (requires Linux 5.6+)".to_string()
            },
            remediation: (!openat2_ok).then(|| {
                "upgrade to Linux 5.6+ for TOCTOU-free openat2 path resolution".to_string()
            }),
        });

        // 3. Namespaces & isolation
        let max_userns =
            read_trim("/proc/sys/user/max_user_namespaces").and_then(|v| v.parse::<i64>().ok());
        checks.push(KernelFeatureCheck {
            id: "ns.user",
            category: "namespaces",
            min_kernel: "3.8 (idmap: 5.12)",
            status: if max_userns.is_some_and(|n| n > 0) {
                FeatureStatus::Available
            } else if max_userns == Some(0) {
                FeatureStatus::NotConfigured
            } else {
                FeatureStatus::Unsupported
            },
            summary: match max_userns {
                Some(n) if n > 0 => format!("User namespaces enabled (max_user_namespaces={n})"),
                Some(0) => "User namespaces disabled (max_user_namespaces=0)".to_string(),
                _ => "User namespace sysctl unavailable".to_string(),
            },
            remediation: (!max_userns.is_some_and(|n| n > 0)).then(|| {
                "set user.max_user_namespaces > 0 for pod hostUsers: false isolation".to_string()
            }),
        });

        let timens_ok = Path::new("/proc/self/ns/time").exists();
        checks.push(KernelFeatureCheck {
            id: "ns.time",
            category: "namespaces",
            min_kernel: "5.6",
            status: if timens_ok {
                FeatureStatus::Available
            } else {
                FeatureStatus::Unsupported
            },
            summary: if timens_ok {
                "Time namespace (/proc/self/ns/time) supported".to_string()
            } else {
                "Time namespace unavailable (requires Linux 5.6+)".to_string()
            },
            remediation: (!timens_ok)
                .then(|| "upgrade to Linux 5.6+ with CONFIG_TIME_NS=y".to_string()),
        });

        let cgroup_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        checks.push(KernelFeatureCheck {
            id: "ns.cgroup_v2",
            category: "namespaces",
            min_kernel: "4.15",
            status: if cgroup_v2 {
                FeatureStatus::Enforced
            } else {
                FeatureStatus::Unsupported
            },
            summary: if cgroup_v2 {
                "cgroup v2 unified hierarchy active".to_string()
            } else {
                "cgroup v2 unified hierarchy not mounted".to_string()
            },
            remediation: (!cgroup_v2)
                .then(|| "boot with systemd.unified_cgroup_hierarchy=1".to_string()),
        });

        // 4. Integrity
        let dm_verity = Path::new("/sys/module/dm_verity").exists()
            || fs::read_to_string("/proc/mounts")
                .map(|m| m.contains("dm-verity"))
                .unwrap_or(false);
        checks.push(KernelFeatureCheck {
            id: "integrity.dm_verity",
            category: "integrity",
            min_kernel: "3.4",
            status: if dm_verity {
                FeatureStatus::Available
            } else {
                FeatureStatus::NotConfigured
            },
            summary: if dm_verity {
                "dm-verity kernel module loaded".to_string()
            } else {
                "dm-verity module not loaded".to_string()
            },
            remediation: (!dm_verity)
                .then(|| "use a dm-verity verified rootfs or load dm_verity module".to_string()),
        });

        let ima_policy = Path::new("/sys/kernel/security/ima/policy").exists()
            || Path::new("/sys/kernel/security/ima/ascii_runtime_measurements").exists();
        let evm_active = read_trim("/sys/kernel/security/evm").is_some_and(|v| v != "0");
        checks.push(KernelFeatureCheck {
            id: "integrity.ima_evm",
            category: "integrity",
            min_kernel: "3.10",
            status: if ima_policy && evm_active {
                FeatureStatus::Enforced
            } else if ima_policy {
                FeatureStatus::Available
            } else {
                FeatureStatus::Unsupported
            },
            summary: format!(
                "IMA={}, EVM={}",
                if ima_policy { "present" } else { "absent" },
                if evm_active { "enabled" } else { "disabled" }
            ),
            remediation: (!(ima_policy && evm_active)).then(|| {
                "enable IMA/EVM appraisal (ima_policy=tcb / ima_appraise=enforce)".to_string()
            }),
        });

        let tpm_present = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
        let pcr7 = read_trim("/sys/class/tpm/tpm0/pcr-sha256/7");
        checks.push(KernelFeatureCheck {
            id: "integrity.tpm2",
            category: "integrity",
            min_kernel: "4.12",
            status: if tpm_present {
                FeatureStatus::Available
            } else {
                FeatureStatus::Unsupported
            },
            summary: if tpm_present {
                match pcr7 {
                    Some(v) => format!(
                        "TPM 2.0 resource manager present (PCR7={}...)",
                        &v[..v.len().min(16)]
                    ),
                    None => "TPM 2.0 device present (/dev/tpmrm0)".to_string(),
                }
            } else {
                "No TPM 2.0 device (/dev/tpmrm0) detected".to_string()
            },
            remediation: (!tpm_present).then(|| {
                "attach a vTPM/TPM 2.0 device for measured boot and node key sealing".to_string()
            }),
        });

        let secure_boot = read_secure_boot_enabled();
        checks.push(KernelFeatureCheck {
            id: "integrity.secure_boot",
            category: "integrity",
            min_kernel: "EFI",
            status: match secure_boot {
                Some(true) => FeatureStatus::Enforced,
                Some(false) => FeatureStatus::NotConfigured,
                None => FeatureStatus::Unsupported,
            },
            summary: match secure_boot {
                Some(true) => "UEFI Secure Boot enabled".to_string(),
                Some(false) => "UEFI Secure Boot disabled".to_string(),
                None => "UEFI Secure Boot efivar unavailable (non-EFI or VM)".to_string(),
            },
            remediation: (secure_boot != Some(true)).then(|| {
                "enable UEFI Secure Boot and boot a signed UKI on bare metal / PXE".to_string()
            }),
        });

        // 5. Kernel hardening sysctls
        for spec in KERNEL_HARDENING_SYSCTLS {
            match read_trim(spec.proc_path) {
                Some(val) => {
                    let ok = (spec.validator)(&val);
                    checks.push(KernelFeatureCheck {
                        id: spec.key,
                        category: "sysctl",
                        min_kernel: spec.min_kernel,
                        status: if ok {
                            FeatureStatus::Enforced
                        } else {
                            FeatureStatus::NotConfigured
                        },
                        summary: format!(
                            "{} = {} (recommended: {})",
                            spec.key, val, spec.recommended
                        ),
                        remediation: (!ok).then(|| spec.remediation.to_string()),
                    });
                }
                None => {
                    checks.push(KernelFeatureCheck {
                        id: spec.key,
                        category: "sysctl",
                        min_kernel: spec.min_kernel,
                        status: FeatureStatus::Unsupported,
                        summary: format!("{} unavailable on this kernel", spec.key),
                        remediation: Some(spec.remediation.to_string()),
                    });
                }
            }
        }

        // 6. Network kernel security
        let wg_loaded = Path::new("/sys/module/wireguard").exists();
        checks.push(KernelFeatureCheck {
            id: "net.wireguard",
            category: "network",
            min_kernel: "5.6",
            status: if wg_loaded {
                FeatureStatus::Available
            } else {
                FeatureStatus::NotConfigured
            },
            summary: if wg_loaded {
                "WireGuard kernel module loaded".to_string()
            } else {
                "WireGuard kernel module not currently loaded".to_string()
            },
            remediation: (!wg_loaded).then(|| {
                "modprobe wireguard and enable node-to-node WireGuard mesh encryption".to_string()
            }),
        });

        Self {
            kernel_release,
            checks,
        }
    }

    /// Evaluates whether this host satisfies `--strict-kernel` startup requirements.
    pub fn evaluate_strict(&self) -> StrictKernelEvaluation {
        let required_ids = [
            "lsm.landlock",
            "lsm.seccomp",
            "proc.openat2",
            "ns.cgroup_v2",
            "kernel.kptr_restrict",
            "kernel.dmesg_restrict",
            "kernel.unprivileged_bpf_disabled",
            "kernel.yama.ptrace_scope",
            "fs.protected_symlinks",
            "fs.protected_hardlinks",
        ];

        let mut failures = Vec::new();
        for req in required_ids {
            match self.checks.iter().find(|c| c.id == req) {
                Some(c)
                    if matches!(c.status, FeatureStatus::Enforced | FeatureStatus::Available) => {}
                Some(c) => {
                    let hint = c
                        .remediation
                        .as_deref()
                        .unwrap_or("enable this kernel feature");
                    failures.push(format!("{}: {} ({hint})", c.id, c.summary));
                }
                None => {
                    failures.push(format!("{req}: missing from kernel probe"));
                }
            }
        }

        StrictKernelEvaluation {
            passed: failures.is_empty(),
            failures,
        }
    }
}

fn read_secure_boot_enabled() -> Option<bool> {
    let path = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    let bytes = fs::read(path).ok()?;
    // EFI variable format: 4-byte attributes followed by 1-byte value (1 = enabled, 0 = disabled).
    if bytes.len() >= 5 {
        Some(bytes[4] == 1)
    } else {
        None
    }
}
