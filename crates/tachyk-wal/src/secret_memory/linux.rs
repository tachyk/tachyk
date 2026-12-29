//! Linux backends for [`super::SecretMemory`].

use super::{FALLBACKS, MAPPED_MEMFD, SecretMemoryBackend, SecretMemoryMode, secret_memory_mode};
use parking_lot::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

/// Upper bound on arena growth (pages are only committed on demand).
const MAX_ARENA_BYTES: usize = 64 * 1024 * 1024;

pub(super) enum Inner {
    /// One page slot inside the shared `memfd_secret` arena.
    Slot {
        ptr: *mut u8,
        slot: usize,
    },
    /// Dedicated `memfd_secret` mapping for secrets larger than one page.
    Secret {
        ptr: *mut u8,
        len: usize,
    },
    /// Roadmap 1.6 anonymous mapping.
    Mmap {
        ptr: *mut u8,
        len: usize,
        locked: bool,
        dontdump: bool,
    },
    Heap(Box<[u8]>),
}

fn page_size() -> usize {
    // SAFETY: sysconf has no memory-safety preconditions.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as usize } else { 4096 }
}

fn os_error(operation: &str) -> String {
    format!("{operation} failed: {}", std::io::Error::last_os_error())
}

fn memfd_secret_fd() -> Option<libc::c_int> {
    // SAFETY: plain syscall with scalar arguments.
    let rc = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC as libc::c_uint) };
    if rc < 0 {
        super::record_fallback_reason(os_error("memfd_secret(2)"));
        None
    } else {
        Some(rc as libc::c_int)
    }
}

const PROBE_SIGNAL_BASE: libc::c_int = 128;

extern "C" fn stop_probe_child(sig: libc::c_int) {
    // SAFETY: _exit is async-signal-safe and only terminates the probe child.
    unsafe { libc::_exit(PROBE_SIGNAL_BASE + sig) };
}

fn signal_name(sig: libc::c_int) -> String {
    match sig {
        libc::SIGBUS => "SIGBUS".to_string(),
        libc::SIGSEGV => "SIGSEGV".to_string(),
        libc::SIGSYS => "SIGSYS".to_string(),
        other => format!("signal {other}"),
    }
}

/// Faults in `[ptr, ptr+len)` inside a child so that a fatal signal on first access
/// (for example `SIGBUS` when RLIMIT_MEMLOCK is exhausted or the kernel cannot provide
/// a secret page) terminates only the child. Returns `true` when every page is resident.
pub(super) fn fault_in_child(ptr: *mut u8, len: usize) -> bool {
    let addr = ptr as usize;
    let ps = page_size();
    // Prepare the signal dispositions before forking; the child only inherits them
    // and installs them below.
    // SAFETY: an all-zero sigaction is valid storage and is filled in before use.
    let (action, set) = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = stop_probe_child as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in [libc::SIGBUS, libc::SIGSEGV] {
            libc::sigaddset(&mut set, sig);
        }
        (action, set)
    };
    // SAFETY: the child only installs signal handlers, touches its own mapping with
    // volatile accesses, and exits via _exit, taking no locks and allocating nothing.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        super::record_fallback_reason(os_error("forking the memfd_secret probe process"));
        return false;
    }
    if pid == 0 {
        // SAFETY: async-signal-safe calls on local, initialized signal structures.
        // Replacing inherited handlers keeps a fault from running application code.
        unsafe {
            libc::sigaction(libc::SIGBUS, &action, std::ptr::null_mut());
            libc::sigaction(libc::SIGSEGV, &action, std::ptr::null_mut());
            libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        }
        let mut off = 0usize;
        while off < len {
            // SAFETY: addr + off lies inside the child's mapping of len bytes.
            unsafe {
                let p = (addr + off) as *mut u8;
                let v = std::ptr::read_volatile(p);
                std::ptr::write_volatile(p, v);
            }
            off += ps;
        }
        // SAFETY: terminates the child without running atexit handlers.
        unsafe { libc::_exit(0) };
    }
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: status is a valid out pointer.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            break;
        }
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        super::record_fallback_reason(os_error("waiting for the memfd_secret probe process"));
        return false;
    }
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        return true;
    }
    let signal = if libc::WIFSIGNALED(status) {
        Some(libc::WTERMSIG(status))
    } else if libc::WIFEXITED(status)
        && [libc::SIGBUS, libc::SIGSEGV]
            .iter()
            .any(|sig| libc::WEXITSTATUS(status) == PROBE_SIGNAL_BASE + sig)
    {
        Some(libc::WEXITSTATUS(status) - PROBE_SIGNAL_BASE)
    } else {
        None
    };
    let reason = match signal {
        Some(sig) => format!(
            "first access to a memfd_secret mapping raised {} in the probe process (check RLIMIT_MEMLOCK and kernel support)",
            signal_name(sig)
        ),
        None => "the memfd_secret probe process exited abnormally".to_string(),
    };
    super::record_fallback_reason(reason);
    false
}

/// Returns `true` when `/proc/self/maps` labels the mapping containing `addr` as `secretmem`.
pub(super) fn mapping_is_secretmem(addr: usize) -> bool {
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return false;
    };
    for line in maps.lines() {
        let Some((range, _)) = line.split_once(' ') else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            continue;
        };
        if addr >= start && addr < end {
            return line.contains("/secretmem");
        }
    }
    false
}

struct Arena {
    base: *mut u8,
    page: usize,
    reserved_pages: usize,
    committed_pages: usize,
    free_slots: Vec<usize>,
    next_fresh: usize,
    exhausted: bool,
}

// SAFETY: the arena is only accessed behind a mutex and owns its mapping.
unsafe impl Send for Arena {}

impl Arena {
    fn new() -> Option<Self> {
        let fd = memfd_secret_fd()?;
        let page = page_size();
        let mut limit = MAX_ARENA_BYTES;
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `rl` is a valid out pointer.
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rl) } == 0
            && rl.rlim_cur != libc::RLIM_INFINITY
        {
            limit = limit.min(rl.rlim_cur as usize);
        }
        let reserved_pages = limit / page;
        if reserved_pages == 0 {
            super::record_fallback_reason(
                "RLIMIT_MEMLOCK does not allow even one locked memory page".to_string(),
            );
            // SAFETY: closing our own descriptor.
            unsafe { libc::close(fd) };
            return None;
        }
        let size = reserved_pages * page;
        // SAFETY: fd is a valid memfd_secret descriptor.
        let trunc = unsafe { libc::ftruncate(fd, size as libc::off_t) };
        if trunc != 0 {
            super::record_fallback_reason(os_error("sizing the memfd_secret file"));
        }
        let raw = if trunc == 0 {
            // SAFETY: shared mapping of the secretmem file.
            unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            }
        } else {
            libc::MAP_FAILED
        };
        if trunc == 0 && raw == libc::MAP_FAILED {
            super::record_fallback_reason(os_error("mapping the memfd_secret file"));
        }
        // SAFETY: the mapping keeps the file alive; closing the descriptor is safe.
        unsafe { libc::close(fd) };
        if raw == libc::MAP_FAILED || raw.is_null() {
            return None;
        }
        let ptr = raw.cast::<u8>();
        let probed = fault_in_child(ptr, page);
        if !probed || !mapping_is_secretmem(ptr as usize) {
            if probed {
                super::record_fallback_reason(
                    "the mapping could not be verified as secretmem in /proc/self/maps".to_string(),
                );
            }
            // SAFETY: unmapping the reservation created above.
            unsafe { libc::munmap(raw, size) };
            return None;
        }
        MAPPED_MEMFD.store(page as u64, Ordering::Relaxed);
        Some(Self {
            base: ptr,
            page,
            reserved_pages,
            committed_pages: 1,
            free_slots: Vec::new(),
            next_fresh: 0,
            exhausted: false,
        })
    }

    fn alloc_page(&mut self) -> Option<(usize, *mut u8)> {
        let slot = if let Some(slot) = self.free_slots.pop() {
            slot
        } else if self.next_fresh < self.reserved_pages && !self.exhausted {
            let slot = self.next_fresh;
            if slot >= self.committed_pages {
                // SAFETY: page `slot` lies inside the reserved mapping.
                let next = unsafe { self.base.add(slot * self.page) };
                if !fault_in_child(next, self.page) {
                    self.exhausted = true;
                    return None;
                }
                self.committed_pages += 1;
            }
            self.next_fresh += 1;
            MAPPED_MEMFD.store((self.committed_pages * self.page) as u64, Ordering::Relaxed);
            slot
        } else {
            return None;
        };
        // SAFETY: slot is below committed_pages.
        Some((slot, unsafe { self.base.add(slot * self.page) }))
    }
}

static ARENA: OnceLock<Option<Mutex<Arena>>> = OnceLock::new();

fn arena() -> Option<&'static Mutex<Arena>> {
    ARENA.get_or_init(|| Arena::new().map(Mutex::new)).as_ref()
}

pub(super) fn memfd_secret_available() -> bool {
    arena().is_some()
}

fn alloc_mmap(len: usize) -> Inner {
    let page = page_size();
    let map_len = len.div_ceil(page).max(1) * page;
    // SAFETY: anonymous private RW mapping.
    let raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            map_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED || raw.is_null() {
        return Inner::Heap(vec![0u8; len].into_boxed_slice());
    }
    // SAFETY: `raw` is page-aligned and valid for `map_len` bytes.
    let dontdump = unsafe { libc::madvise(raw, map_len, libc::MADV_DONTDUMP) == 0 };
    // Best-effort mlock: never fail under restricted RLIMIT_MEMLOCK.
    let locked = unsafe { libc::mlock(raw, map_len) == 0 };
    Inner::Mmap {
        ptr: raw.cast::<u8>(),
        len: map_len,
        locked,
        dontdump,
    }
}

fn alloc_dedicated_secretmem(len: usize) -> Option<Inner> {
    let fd = memfd_secret_fd()?;
    let page = page_size();
    let map_len = len.div_ceil(page).max(1) * page;
    // SAFETY: fd is valid.
    let trunc = unsafe { libc::ftruncate(fd, map_len as libc::off_t) };
    if trunc != 0 {
        super::record_fallback_reason(os_error("sizing the memfd_secret file"));
    }
    let raw = if trunc == 0 {
        // SAFETY: shared mapping of the secretmem file.
        unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        }
    } else {
        libc::MAP_FAILED
    };
    if trunc == 0 && raw == libc::MAP_FAILED {
        super::record_fallback_reason(os_error("mapping the memfd_secret file"));
    }
    // SAFETY: close our descriptor; the mapping holds the reference.
    unsafe { libc::close(fd) };
    if raw == libc::MAP_FAILED || raw.is_null() {
        return None;
    }
    let ptr = raw.cast::<u8>();
    if !fault_in_child(ptr, map_len) {
        // SAFETY: unmap the failed mapping.
        unsafe { libc::munmap(raw, map_len) };
        return None;
    }
    MAPPED_MEMFD.fetch_add(map_len as u64, Ordering::Relaxed);
    Some(Inner::Secret { ptr, len: map_len })
}

pub(super) fn allocate(len: usize) -> (Inner, SecretMemoryBackend) {
    let wants_memfd = secret_memory_mode() != SecretMemoryMode::Mmap;
    if wants_memfd {
        let page = page_size();
        if len <= page {
            if let Some(a) = arena()
                && let Some((slot, ptr)) = a.lock().alloc_page()
            {
                // SAFETY: fresh page slot exclusively owned by this allocation.
                unsafe { std::ptr::write_bytes(ptr, 0, page) };
                return (Inner::Slot { ptr, slot }, SecretMemoryBackend::MemfdSecret);
            }
        } else if arena().is_some()
            && let Some(inner) = alloc_dedicated_secretmem(len)
        {
            return (inner, SecretMemoryBackend::MemfdSecret);
        }
        FALLBACKS.fetch_add(1, Ordering::Relaxed);
        super::record_fallback_reason(
            "the memfd_secret arena reached its locked-memory budget".to_string(),
        );
    }
    let inner = alloc_mmap(len);
    let backend = match inner {
        Inner::Mmap { .. } => SecretMemoryBackend::Mmap,
        _ => SecretMemoryBackend::Heap,
    };
    if wants_memfd {
        super::log_fallback_once(backend);
    }
    (inner, backend)
}

pub(super) fn fallback_status() -> Option<String> {
    if secret_memory_mode() == SecretMemoryMode::Mmap {
        return None;
    }
    if let Some(a) = arena()
        && !a.lock().exhausted
    {
        return super::recorded_fallback_reason();
    }
    Some(
        super::recorded_fallback_reason()
            .unwrap_or_else(|| "memfd_secret is unavailable".to_string()),
    )
}

pub(super) fn ptr(inner: &Inner) -> *const u8 {
    match inner {
        Inner::Slot { ptr, .. } | Inner::Secret { ptr, .. } | Inner::Mmap { ptr, .. } => {
            ptr.cast_const()
        }
        Inner::Heap(b) => b.as_ptr(),
    }
}

pub(super) fn ptr_mut(inner: &mut Inner) -> *mut u8 {
    match inner {
        Inner::Slot { ptr, .. } | Inner::Secret { ptr, .. } | Inner::Mmap { ptr, .. } => *ptr,
        Inner::Heap(b) => b.as_mut_ptr(),
    }
}

pub(super) fn is_locked(inner: &Inner) -> bool {
    match inner {
        // secretmem pages are locked into RAM by the kernel and never swapped.
        Inner::Slot { .. } | Inner::Secret { .. } => true,
        Inner::Mmap { locked, .. } => *locked,
        Inner::Heap(_) => false,
    }
}

pub(super) fn is_dontdump(inner: &Inner) -> bool {
    match inner {
        Inner::Slot { .. } | Inner::Secret { .. } => true,
        Inner::Mmap { dontdump, .. } => *dontdump,
        Inner::Heap(_) => false,
    }
}

pub(super) fn release(inner: &mut Inner) {
    match inner {
        Inner::Slot { ptr, slot } => {
            let page = page_size();
            // SAFETY: the slot is still owned here; wipe the whole page.
            unsafe { std::ptr::write_bytes(*ptr, 0, page) };
            if let Some(a) = arena() {
                a.lock().free_slots.push(*slot);
            }
        }
        Inner::Secret { ptr, len } => {
            // SAFETY: wipe and unmap the dedicated secretmem mapping.
            unsafe {
                for i in 0..*len {
                    std::ptr::write_volatile(ptr.add(i), 0);
                }
                libc::munmap(ptr.cast::<libc::c_void>(), *len);
            }
            MAPPED_MEMFD.fetch_sub(*len as u64, Ordering::Relaxed);
        }
        Inner::Mmap {
            ptr, len, locked, ..
        } => {
            // SAFETY: wipe and unmap the anonymous mapping.
            unsafe {
                for i in 0..*len {
                    std::ptr::write_volatile(ptr.add(i), 0);
                }
                if *locked {
                    libc::munlock(ptr.cast::<libc::c_void>(), *len);
                }
                libc::munmap(ptr.cast::<libc::c_void>(), *len);
            }
        }
        Inner::Heap(b) => super::zeroize_slice(b),
    }
}

/// Drops `secret` and reports whether its storage was all zero right after the
/// drop-time wipe. Returns `None` when the storage was unmapped by the drop and can
/// no longer be inspected. Arena slots stay mapped after release, so they can be
/// checked; the arena lock is held from the wipe until the check, so no concurrent
/// allocation can reuse the slot in between.
#[cfg(test)]
pub(super) fn drop_and_check_wiped(mut secret: super::SecretMemory) -> Option<bool> {
    let len = secret.len;
    if len > 0 {
        // SAFETY: the storage is valid for `len` bytes until `release` runs.
        let slice = unsafe { std::slice::from_raw_parts_mut(ptr_mut(&mut secret.inner), len) };
        super::zeroize_slice(slice);
    }
    let wiped = match &secret.inner {
        Inner::Slot { ptr, slot } => {
            let page = page_size();
            let a = arena().expect("slot implies arena");
            let mut guard = a.lock();
            // SAFETY: the slot is still owned here; wipe the whole page.
            unsafe { std::ptr::write_bytes(*ptr, 0, page) };
            // SAFETY: the slot stays mapped for the lifetime of the arena.
            let bytes = unsafe { std::slice::from_raw_parts(ptr.cast_const(), page) };
            let zero = bytes.iter().all(|&b| b == 0);
            guard.free_slots.push(*slot);
            Some(zero)
        }
        _ => None,
    };
    let backend = secret.backend;
    // Skip `Drop` (which would wipe and release a second time) and free the handle.
    let inner = std::mem::replace(
        &mut secret.inner,
        Inner::Heap(Vec::new().into_boxed_slice()),
    );
    std::mem::forget(secret);
    if wiped.is_none() {
        let mut inner = inner;
        release(&mut inner);
    }
    super::count_free(backend);
    wiped
}
