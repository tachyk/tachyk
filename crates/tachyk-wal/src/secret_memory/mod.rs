//! Hardened storage for long-lived key material (roadmap 3.4).
//!
//! [`SecretMemory`] holds secret bytes in memory that is excluded from core dumps
//! and zeroized on drop. Two Linux backends exist:
//!
//! - `memfd_secret`: pages created by `memfd_secret(2)` (Linux 5.14+) are removed
//!   from the kernel direct map, cannot be swapped, and are excluded from
//!   hibernation images. They are charged against `RLIMIT_MEMLOCK`.
//! - `mmap`: the roadmap 1.6 path, a page-aligned private anonymous mapping with
//!   `MADV_DONTDUMP` and best-effort `mlock`.
//!
//! The backend is chosen once per process from `--secret-memory auto|memfd-secret|mmap`
//! (or `TACHYK_SECRET_MEMORY`). `auto` uses `memfd_secret` when a runtime probe
//! succeeds and otherwise falls back to `mmap`. Every `memfd_secret` page is faulted
//! in by a short-lived probe child before the parent touches it, because exceeding
//! `RLIMIT_MEMLOCK` raises `SIGBUS` on first access instead of returning an error.
//! When the locked-memory budget is exhausted, new secrets use the `mmap` backend.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// Requested secret-memory backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretMemoryMode {
    /// Use `memfd_secret` when the runtime probe succeeds, otherwise `mmap`.
    Auto,
    /// Prefer `memfd_secret`; fall back to `mmap` when unavailable or exhausted.
    MemfdSecret,
    /// Always use the page-aligned anonymous `mmap` backend.
    Mmap,
}

impl SecretMemoryMode {
    /// Parses `auto`, `memfd-secret` (also `memfd_secret`), or `mmap`.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "memfd-secret" | "memfd_secret" => Ok(Self::MemfdSecret),
            "mmap" => Ok(Self::Mmap),
            other => Err(format!(
                "invalid secret memory mode '{other}' (expected auto, memfd-secret, or mmap)"
            )),
        }
    }

    /// Stable lowercase name of the mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::MemfdSecret => "memfd-secret",
            Self::Mmap => "mmap",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Auto => 0,
            Self::MemfdSecret => 1,
            Self::Mmap => 2,
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            1 => Self::MemfdSecret,
            2 => Self::Mmap,
            _ => Self::Auto,
        }
    }
}

/// Environment variable read when no CLI flag configured the mode.
pub const SECRET_MEMORY_ENV: &str = "TACHYK_SECRET_MEMORY";

static MODE: AtomicU8 = AtomicU8::new(0);
static MODE_EXPLICIT: AtomicU8 = AtomicU8::new(0);

/// Sets the process-wide secret-memory mode. Call before key material is loaded.
/// Invalid values return an error and leave the mode unchanged.
pub fn configure_secret_memory(value: &str) -> Result<SecretMemoryMode, String> {
    let mode = SecretMemoryMode::parse(value)?;
    MODE.store(mode.code(), Ordering::SeqCst);
    MODE_EXPLICIT.store(1, Ordering::SeqCst);
    Ok(mode)
}

/// Returns the configured mode, reading `TACHYK_SECRET_MEMORY` when no flag was set.
pub fn secret_memory_mode() -> SecretMemoryMode {
    if MODE_EXPLICIT.load(Ordering::SeqCst) == 0
        && let Ok(v) = std::env::var(SECRET_MEMORY_ENV)
        && let Ok(mode) = SecretMemoryMode::parse(&v)
    {
        return mode;
    }
    SecretMemoryMode::from_code(MODE.load(Ordering::SeqCst))
}

/// Backend that currently stores one secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretMemoryBackend {
    /// `memfd_secret(2)` pages removed from the kernel direct map.
    MemfdSecret,
    /// Anonymous `mmap` page with `MADV_DONTDUMP` and best-effort `mlock`.
    Mmap,
    /// Heap allocation (non-Linux targets or when `mmap` fails).
    Heap,
}

impl SecretMemoryBackend {
    /// Stable lowercase label used in Prometheus metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MemfdSecret => "memfd-secret",
            Self::Mmap => "mmap",
            Self::Heap => "heap",
        }
    }
}

/// Snapshot of secret-memory counters for Prometheus exposition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecretMemoryStats {
    /// 1 when the runtime probe found `memfd_secret` usable.
    pub memfd_secret_available: u64,
    /// Live secrets stored in `memfd_secret` pages.
    pub live_memfd_secret: u64,
    /// Live secrets stored in anonymous `mmap` pages.
    pub live_mmap: u64,
    /// Live secrets stored on the heap.
    pub live_heap: u64,
    /// Bytes of `memfd_secret` pages currently mapped.
    pub memfd_secret_mapped_bytes: u64,
    /// Cumulative allocations served from `memfd_secret`.
    pub allocations_memfd_secret: u64,
    /// Cumulative allocations served from anonymous `mmap`.
    pub allocations_mmap: u64,
    /// Cumulative allocations served from the heap.
    pub allocations_heap: u64,
    /// Cumulative allocations that wanted `memfd_secret` but fell back.
    pub fallbacks_total: u64,
}

static LIVE_MEMFD: AtomicU64 = AtomicU64::new(0);
static LIVE_MMAP: AtomicU64 = AtomicU64::new(0);
static LIVE_HEAP: AtomicU64 = AtomicU64::new(0);
static MAPPED_MEMFD: AtomicU64 = AtomicU64::new(0);
static ALLOC_MEMFD: AtomicU64 = AtomicU64::new(0);
static ALLOC_MMAP: AtomicU64 = AtomicU64::new(0);
static ALLOC_HEAP: AtomicU64 = AtomicU64::new(0);
static FALLBACKS: AtomicU64 = AtomicU64::new(0);

fn count_alloc(backend: SecretMemoryBackend) {
    match backend {
        SecretMemoryBackend::MemfdSecret => {
            LIVE_MEMFD.fetch_add(1, Ordering::Relaxed);
            ALLOC_MEMFD.fetch_add(1, Ordering::Relaxed);
        }
        SecretMemoryBackend::Mmap => {
            LIVE_MMAP.fetch_add(1, Ordering::Relaxed);
            ALLOC_MMAP.fetch_add(1, Ordering::Relaxed);
        }
        SecretMemoryBackend::Heap => {
            LIVE_HEAP.fetch_add(1, Ordering::Relaxed);
            ALLOC_HEAP.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn count_free(backend: SecretMemoryBackend) {
    let counter = match backend {
        SecretMemoryBackend::MemfdSecret => &LIVE_MEMFD,
        SecretMemoryBackend::Mmap => &LIVE_MMAP,
        SecretMemoryBackend::Heap => &LIVE_HEAP,
    };
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(1))
    });
}

/// Returns the current secret-memory counters.
pub fn secret_memory_stats() -> SecretMemoryStats {
    SecretMemoryStats {
        memfd_secret_available: u64::from(memfd_secret_available()),
        live_memfd_secret: LIVE_MEMFD.load(Ordering::Relaxed),
        live_mmap: LIVE_MMAP.load(Ordering::Relaxed),
        live_heap: LIVE_HEAP.load(Ordering::Relaxed),
        memfd_secret_mapped_bytes: MAPPED_MEMFD.load(Ordering::Relaxed),
        allocations_memfd_secret: ALLOC_MEMFD.load(Ordering::Relaxed),
        allocations_mmap: ALLOC_MMAP.load(Ordering::Relaxed),
        allocations_heap: ALLOC_HEAP.load(Ordering::Relaxed),
        fallbacks_total: FALLBACKS.load(Ordering::Relaxed),
    }
}

/// Renders the `tachyk_secret_memory_*` Prometheus series.
pub fn render_prometheus_metrics() -> String {
    use std::fmt::Write as _;
    let s = secret_memory_stats();
    let mode = secret_memory_mode();
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# HELP tachyk_secret_memory_memfd_secret_available Whether memfd_secret(2) is usable on this kernel (1=available, 0=unavailable)."
    );
    let _ = writeln!(
        out,
        "# TYPE tachyk_secret_memory_memfd_secret_available gauge"
    );
    let _ = writeln!(
        out,
        "tachyk_secret_memory_memfd_secret_available {}",
        s.memfd_secret_available
    );
    let _ = writeln!(
        out,
        "# HELP tachyk_secret_memory_mode Configured secret memory mode (1 for the active mode)."
    );
    let _ = writeln!(out, "# TYPE tachyk_secret_memory_mode gauge");
    for m in [
        SecretMemoryMode::Auto,
        SecretMemoryMode::MemfdSecret,
        SecretMemoryMode::Mmap,
    ] {
        let _ = writeln!(
            out,
            "tachyk_secret_memory_mode{{mode=\"{}\"}} {}",
            m.as_str(),
            u8::from(m == mode)
        );
    }
    let _ = writeln!(
        out,
        "# HELP tachyk_secret_memory_keys Live key-material allocations by storage backend."
    );
    let _ = writeln!(out, "# TYPE tachyk_secret_memory_keys gauge");
    for (label, v) in [
        ("memfd-secret", s.live_memfd_secret),
        ("mmap", s.live_mmap),
        ("heap", s.live_heap),
    ] {
        let _ = writeln!(out, "tachyk_secret_memory_keys{{backend=\"{label}\"}} {v}");
    }
    let _ = writeln!(
        out,
        "# HELP tachyk_secret_memory_mapped_bytes Bytes of memfd_secret pages mapped for key material."
    );
    let _ = writeln!(out, "# TYPE tachyk_secret_memory_mapped_bytes gauge");
    let _ = writeln!(
        out,
        "tachyk_secret_memory_mapped_bytes {}",
        s.memfd_secret_mapped_bytes
    );
    let _ = writeln!(
        out,
        "# HELP tachyk_secret_memory_allocations_total Cumulative key-material allocations by storage backend."
    );
    let _ = writeln!(out, "# TYPE tachyk_secret_memory_allocations_total counter");
    for (label, v) in [
        ("memfd-secret", s.allocations_memfd_secret),
        ("mmap", s.allocations_mmap),
        ("heap", s.allocations_heap),
    ] {
        let _ = writeln!(
            out,
            "tachyk_secret_memory_allocations_total{{backend=\"{label}\"}} {v}"
        );
    }
    let _ = writeln!(
        out,
        "# HELP tachyk_secret_memory_fallbacks_total Cumulative allocations that requested memfd_secret but used the mmap fallback."
    );
    let _ = writeln!(out, "# TYPE tachyk_secret_memory_fallbacks_total counter");
    let _ = writeln!(
        out,
        "tachyk_secret_memory_fallbacks_total {}",
        s.fallbacks_total
    );
    out
}

static FALLBACK_REASON: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static FALLBACK_LOGGED: std::sync::Once = std::sync::Once::new();

#[cfg(target_os = "linux")]
fn record_fallback_reason(reason: String) {
    let _ = FALLBACK_REASON.set(reason);
}

fn recorded_fallback_reason() -> Option<String> {
    FALLBACK_REASON.get().cloned()
}

fn log_fallback_once(backend: SecretMemoryBackend) {
    FALLBACK_LOGGED.call_once(|| {
        use std::io::Write;
        let reason = recorded_fallback_reason()
            .unwrap_or_else(|| "memfd_secret is unavailable".to_string());
        let storage = match backend {
            SecretMemoryBackend::Mmap => {
                "protected anonymous mmap memory (MADV_DONTDUMP and best-effort mlock)"
            }
            _ => "heap memory (zeroized on drop)",
        };
        // Ignore write errors: a closed stderr must not prevent key storage.
        let _ = writeln!(
            std::io::stderr(),
            "warning: memfd_secret key storage unavailable ({reason}); falling back to {storage}. Run tachyk doctor for details."
        );
    });
}

/// Key storage backend selected for this process, with a diagnostic description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMemoryStatus {
    /// Backend used for new key allocations.
    pub backend: SecretMemoryBackend,
    /// True when memfd_secret was requested but another backend is used.
    pub fallback: bool,
    /// Human-readable explanation.
    pub detail: String,
}

/// Probes key storage and reports the selected backend. The probe faults secret
/// pages only in a short-lived child process and never touches a new secret page
/// in the calling process before that child succeeds.
pub fn secret_memory_status() -> SecretMemoryStatus {
    if secret_memory_mode() == SecretMemoryMode::Mmap {
        #[cfg(target_os = "linux")]
        let backend = SecretMemoryBackend::Mmap;
        #[cfg(not(target_os = "linux"))]
        let backend = SecretMemoryBackend::Heap;
        return SecretMemoryStatus {
            backend,
            fallback: false,
            detail: format!(
                "{} storage selected explicitly; it is weaker than memfd_secret because pages remain in the kernel direct map",
                backend.as_str()
            ),
        };
    }
    match imp::fallback_status() {
        None => SecretMemoryStatus {
            backend: SecretMemoryBackend::MemfdSecret,
            fallback: false,
            detail: "memfd_secret is usable; the forked probe accessed a secret page successfully"
                .to_string(),
        },
        Some(reason) => {
            #[cfg(target_os = "linux")]
            let (backend, storage) = (
                SecretMemoryBackend::Mmap,
                "protected anonymous mmap memory (MADV_DONTDUMP and best-effort mlock), which remains in the kernel direct map",
            );
            #[cfg(not(target_os = "linux"))]
            let (backend, storage) = (
                SecretMemoryBackend::Heap,
                "heap memory, which is zeroized on drop but is neither locked nor removed from the kernel direct map",
            );
            SecretMemoryStatus {
                backend,
                fallback: true,
                detail: format!(
                    "memfd_secret key storage unavailable ({reason}); falling back to {storage}"
                ),
            }
        }
    }
}

/// Overwrites `slice` with zeros using volatile writes and a compiler fence.
pub fn zeroize_slice(slice: &mut [u8]) {
    for b in slice {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as imp;

#[cfg(not(target_os = "linux"))]
mod other;
#[cfg(not(target_os = "linux"))]
use other as imp;

/// Returns `true` when the runtime probe found `memfd_secret(2)` usable.
pub fn memfd_secret_available() -> bool {
    imp::memfd_secret_available()
}

/// Returns `true` when new allocations currently try the `memfd_secret` backend.
pub fn memfd_secret_selected() -> bool {
    secret_memory_mode() != SecretMemoryMode::Mmap && memfd_secret_available()
}

/// Returns `true` when `/proc/self/maps` labels the mapping containing `addr` as `secretmem`.
#[doc(hidden)]
pub fn address_in_secretmem_mapping(addr: usize) -> bool {
    imp::mapping_is_secretmem(addr)
}

/// Byte storage for secret material, excluded from core dumps and zeroized on drop.
pub struct SecretMemory {
    inner: imp::Inner,
    len: usize,
    backend: SecretMemoryBackend,
}

// SAFETY: `SecretMemory` exclusively owns its storage and never aliases it.
unsafe impl Send for SecretMemory {}
// SAFETY: Shared references only read initialized bytes of the owned storage.
unsafe impl Sync for SecretMemory {}

impl SecretMemory {
    /// Allocates zeroed secret storage of `len` bytes.
    pub fn zeroed(len: usize) -> Self {
        let (inner, backend) = imp::allocate(len.max(1));
        count_alloc(backend);
        Self {
            inner,
            len,
            backend,
        }
    }

    /// Copies `bytes` into freshly allocated secret storage.
    pub fn from_slice(bytes: &[u8]) -> Self {
        let mut s = Self::zeroed(bytes.len());
        s.as_mut_slice().copy_from_slice(bytes);
        s
    }

    /// Length in bytes of the stored secret.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the stored secret is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Backend that stores this secret.
    pub fn backend(&self) -> SecretMemoryBackend {
        self.backend
    }

    /// Returns `true` if the storage is pinned in RAM (`mlock` or `memfd_secret`).
    pub fn is_locked(&self) -> bool {
        imp::is_locked(&self.inner)
    }

    /// Returns `true` if the storage is excluded from core dumps.
    pub fn is_dontdump(&self) -> bool {
        imp::is_dontdump(&self.inner)
    }

    /// Borrows the stored bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the storage is valid for at least `len` initialized bytes while `self` lives.
        unsafe { std::slice::from_raw_parts(imp::ptr(&self.inner), self.len) }
    }

    /// Mutably borrows the stored bytes.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: the storage is valid and exclusively borrowed for `len` bytes.
        unsafe { std::slice::from_raw_parts_mut(imp::ptr_mut(&mut self.inner), self.len) }
    }

    /// Address of the stored bytes, for tests that inspect `/proc/self/maps`.
    #[doc(hidden)]
    pub fn expose_addr(&self) -> usize {
        imp::ptr(&self.inner) as usize
    }
}

impl Clone for SecretMemory {
    fn clone(&self) -> Self {
        Self::from_slice(self.as_slice())
    }
}

impl std::fmt::Debug for SecretMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecretMemory(<redacted>, {} bytes, {})",
            self.len,
            self.backend.as_str()
        )
    }
}

impl Drop for SecretMemory {
    fn drop(&mut self) {
        if self.len > 0 {
            let len = self.len;
            // SAFETY: the storage is valid for `len` bytes until `release` runs.
            let slice =
                unsafe { std::slice::from_raw_parts_mut(imp::ptr_mut(&mut self.inner), len) };
            zeroize_slice(slice);
        }
        imp::release(&mut self.inner);
        count_free(self.backend);
    }
}

/// Secret text (for example a PEM private key) stored in [`SecretMemory`].
///
/// Dereferences to `str`, so existing call sites that borrow the PEM keep working.
#[derive(Clone)]
pub struct SecretString(SecretMemory);

impl SecretString {
    /// Copies `text` into secret storage and wipes the caller's copy when it is owned.
    pub fn new(text: &str) -> Self {
        Self(SecretMemory::from_slice(text.as_bytes()))
    }

    /// Borrows the secret text.
    pub fn as_str(&self) -> &str {
        // SAFETY/invariant: constructed only from valid UTF-8 and never mutated.
        std::str::from_utf8(self.0.as_slice()).unwrap_or("")
    }

    /// Borrows the secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Backend that stores this secret.
    pub fn backend(&self) -> SecretMemoryBackend {
        self.0.backend()
    }

    /// Address of the stored bytes, for tests.
    #[doc(hidden)]
    pub fn expose_addr(&self) -> usize {
        self.0.expose_addr()
    }
}

impl std::ops::Deref for SecretString {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<String> for SecretString {
    fn from(mut text: String) -> Self {
        let s = Self::new(&text);
        // SAFETY: wiping bytes keeps the (soon dropped) String valid UTF-8 of NULs.
        zeroize_slice(unsafe { text.as_bytes_mut() });
        s
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}
impl Eq for SecretString {}

impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for SecretString {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[cfg(test)]
mod tests;

/// Test helper: drops `secret` and reports whether the storage was zero right after
/// the drop-time wipe (`None` if the storage was unmapped and cannot be inspected).
#[cfg(test)]
pub(crate) fn drop_and_check_wiped(secret: SecretMemory) -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        imp::drop_and_check_wiped(secret)
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop(secret);
        None
    }
}
