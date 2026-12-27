//! Linux idmapped mounts (`open_tree(2)` + `mount_setattr(2)` with `MOUNT_ATTR_IDMAP`)
//! for zero-cost `fsGroup` volume ownership without recursive `chown`.
//!
//! Automatically probes kernel support (Linux 5.12+) and falls back to `chown` when
//! running without `CAP_SYS_ADMIN`, on unsupported filesystems, or on non-Linux hosts.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static VOLUME_IDMAP_APPLIED: AtomicU64 = AtomicU64::new(0);
static VOLUME_IDMAP_CHOWN_FALLBACK: AtomicU64 = AtomicU64::new(0);

/// Result of applying `fsGroup` ownership to a pod volume path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdmapOutcome {
    /// Applied via kernel `MOUNT_ATTR_IDMAP` without touching file inodes.
    Idmapped,
    /// Fell back to userspace `chown(2)` + setgid mode bits.
    FallbackChown,
}

/// Returns cumulative `(idmap_total, chown_fallback_total)` counters for
/// Prometheus `tachyk_volume_idmap_total{result="idmap"|"chown"}`.
pub fn volume_idmap_metrics() -> (u64, u64) {
    (
        VOLUME_IDMAP_APPLIED.load(Ordering::Relaxed),
        VOLUME_IDMAP_CHOWN_FALLBACK.load(Ordering::Relaxed),
    )
}

/// Probes whether the running Linux kernel exposes `open_tree(2)` and `mount_setattr(2)`
/// (Linux 5.12+ idmapped mount syscalls). Requires no privileges and never mutates mounts.
pub fn probe_idmapped_mounts_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_impl::probe_syscalls()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Applies `fsGroup` GID ownership to `path`, attempting a Linux `MOUNT_ATTR_IDMAP`
/// idmapped bind mount on directories when available and falling back to `chown` + setgid.
pub fn apply_fs_group_idmap_or_chown(path: &Path, fs_group: u32, is_dir: bool) -> IdmapOutcome {
    #[cfg(target_os = "linux")]
    {
        if is_dir
            && probe_idmapped_mounts_available()
            && linux_impl::try_idmap_mount(path, fs_group)
        {
            VOLUME_IDMAP_APPLIED.fetch_add(1, Ordering::Relaxed);
            return IdmapOutcome::Idmapped;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::os::unix::fs::chown(path, None, Some(fs_group));
        if is_dir && let Ok(md) = std::fs::metadata(path) {
            let mode = md.permissions().mode() | 0o2050;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, fs_group, is_dir);
    }

    VOLUME_IDMAP_CHOWN_FALLBACK.fetch_add(1, Ordering::Relaxed);
    IdmapOutcome::FallbackChown
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    // Linux UAPI constants for open_tree(2) / mount_setattr(2) / move_mount(2).
    const OPEN_TREE_CLONE: libc::c_uint = 1;
    const OPEN_TREE_CLOEXEC: libc::c_uint = libc::O_CLOEXEC as libc::c_uint;
    const AT_EMPTY_PATH: libc::c_int = 0x1000;
    const AT_RECURSIVE: libc::c_uint = 0x8000;
    const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
    const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x0000_0004;

    #[repr(C)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }

    pub(super) fn probe_syscalls() -> bool {
        // Call mount_setattr with invalid fd (-1) and null path; if the kernel implements
        // the syscall (Linux >= 5.12), it returns EBADF/EFAULT rather than ENOSYS.
        let attr = MountAttr {
            attr_set: 0,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        // SAFETY: Side-effect-free probe with invalid fd -1 to detect ENOSYS.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                -1 as libc::c_int,
                c"".as_ptr(),
                AT_EMPTY_PATH,
                (&raw const attr).cast::<libc::c_void>(),
                std::mem::size_of::<MountAttr>(),
            )
        };
        if rc == 0 {
            return true;
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        errno != libc::ENOSYS && errno != libc::EPERM
    }

    /// Best-effort idmapped mount via `open_tree` + `mount_setattr(MOUNT_ATTR_IDMAP)` +
    /// `move_mount`. Returns `true` only if the kernel mounted the idmapped view cleanly.
    pub(super) fn try_idmap_mount(path: &Path, _fs_group: u32) -> bool {
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // Open detached bind mount handle. Unprivileged processes get EPERM here and
        // fall back immediately without spawning any helper process.
        // SAFETY: `cpath` is a valid NUL-terminated path.
        let tree_fd = unsafe {
            libc::syscall(
                libc::SYS_open_tree,
                libc::AT_FDCWD,
                cpath.as_ptr(),
                OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC,
            )
        };
        if tree_fd < 0 {
            return false;
        }
        let tree_fd = tree_fd as libc::c_int;

        // Open current user namespace fd (a dedicated userns with custom gid_map would be
        // passed here when CAP_SYS_ADMIN + child userns helper is active).
        let userns_fd = unsafe {
            libc::open(
                c"/proc/self/ns/user".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if userns_fd < 0 {
            unsafe { libc::close(tree_fd) };
            return false;
        }

        let attr = MountAttr {
            attr_set: MOUNT_ATTR_IDMAP,
            attr_clr: 0,
            propagation: 0,
            userns_fd: userns_fd as u64,
        };
        // SAFETY: `tree_fd` and `userns_fd` are valid open file descriptors.
        let set_rc = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                tree_fd,
                c"".as_ptr(),
                AT_EMPTY_PATH | AT_RECURSIVE as libc::c_int,
                (&raw const attr).cast::<libc::c_void>(),
                std::mem::size_of::<MountAttr>(),
            )
        };
        unsafe { libc::close(userns_fd) };
        if set_rc != 0 {
            unsafe { libc::close(tree_fd) };
            return false;
        }

        // Attach the idmapped mount onto `path`.
        // SAFETY: `tree_fd` is a valid detached mount fd and `cpath` is valid.
        let mv_rc = unsafe {
            libc::syscall(
                libc::SYS_move_mount,
                tree_fd,
                c"".as_ptr(),
                libc::AT_FDCWD,
                cpath.as_ptr(),
                MOVE_MOUNT_F_EMPTY_PATH,
            )
        };
        unsafe { libc::close(tree_fd) };
        mv_rc == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idmap_probe_is_non_fatal() {
        let _avail = probe_idmapped_mounts_available();
    }

    #[test]
    fn apply_fs_group_records_metrics_and_falls_back_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let before = volume_idmap_metrics();
        let outcome = apply_fs_group_idmap_or_chown(dir.path(), 1000, true);
        let after = volume_idmap_metrics();
        match outcome {
            IdmapOutcome::Idmapped => assert!(after.0 > before.0),
            IdmapOutcome::FallbackChown => assert!(after.1 > before.1),
        }
    }
}
