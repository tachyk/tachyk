//! Transparent Huge Page (`MADV_HUGEPAGE`) staging buffers and memory hints for large
//! store snapshot arenas and prefix scan buffers.
//!
//! Allocations below `HUGE_PAGE_THRESHOLD` (2 MiB) stay on the standard heap allocator so small
//! operations never incur `mmap` syscall overhead or waste huge-page memory.

use std::ptr::NonNull;

/// 2 MiB transparent huge page size on x86_64 and standard 4 KiB-granule aarch64 Linux kernels.
pub const HUGE_PAGE_SIZE: usize = 2 * 1024 * 1024;

/// Minimum buffer capacity that opts into 2 MiB-aligned `mmap` + `MADV_HUGEPAGE`.
pub const HUGE_PAGE_THRESHOLD: usize = HUGE_PAGE_SIZE;

/// Backing allocation strategy selected for a `HugePageBuffer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackingKind {
    /// 2 MiB-aligned anonymous `mmap` region advised with `MADV_HUGEPAGE`.
    HugePageMmap,
    /// 2 MiB-aligned anonymous `mmap` region where `MADV_HUGEPAGE` was unavailable or disabled.
    StandardMmap,
    /// Standard Rust `Vec<u8>` heap allocation (used below threshold or on non-Linux hosts).
    HeapVec,
}

enum BufferStorage {
    #[cfg(target_os = "linux")]
    Mmap {
        ptr: NonNull<u8>,
        capacity: usize,
        len: usize,
        hugepage_advised: bool,
    },
    Vec(Vec<u8>),
}

/// Contiguous byte buffer backed by a 2 MiB-aligned `MADV_HUGEPAGE` mapping on Linux when
/// `capacity >= HUGE_PAGE_THRESHOLD`, falling back cleanly to a standard `Vec<u8>`.
pub struct HugePageBuffer {
    storage: BufferStorage,
}

// SAFETY: `HugePageBuffer` owns its backing memory exclusively with no shared aliasing.
unsafe impl Send for HugePageBuffer {}
unsafe impl Sync for HugePageBuffer {}

impl HugePageBuffer {
    /// Allocates a buffer with at least `capacity` bytes, using 2 MiB-aligned `MADV_HUGEPAGE`
    /// `mmap` on Linux when `capacity >= HUGE_PAGE_THRESHOLD`.
    pub fn with_capacity(capacity: usize) -> Self {
        Self::with_capacity_hint(capacity, true)
    }

    /// Allocates a buffer with explicit control over `MADV_HUGEPAGE` hinting.
    pub fn with_capacity_hint(capacity: usize, prefer_hugepages: bool) -> Self {
        #[cfg(target_os = "linux")]
        if prefer_hugepages
            && capacity >= HUGE_PAGE_THRESHOLD
            && let Some(storage) = try_alloc_hugepage_mmap(capacity)
        {
            return Self { storage };
        }
        #[cfg(not(target_os = "linux"))]
        let _ = prefer_hugepages;

        Self {
            storage: BufferStorage::Vec(Vec::with_capacity(capacity)),
        }
    }

    /// Returns which backing allocation strategy is active for this buffer.
    #[inline]
    pub fn backing(&self) -> BackingKind {
        match &self.storage {
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap {
                hugepage_advised: true,
                ..
            } => BackingKind::HugePageMmap,
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap {
                hugepage_advised: false,
                ..
            } => BackingKind::StandardMmap,
            BufferStorage::Vec(_) => BackingKind::HeapVec,
        }
    }

    /// Returns `true` if `madvise(..., MADV_HUGEPAGE)` succeeded for this buffer.
    #[inline]
    pub fn is_hugepage_advised(&self) -> bool {
        self.backing() == BackingKind::HugePageMmap
    }

    /// Returns `true` if the buffer's base pointer is aligned to `HUGE_PAGE_SIZE` (2 MiB).
    #[inline]
    pub fn is_hugepage_aligned(&self) -> bool {
        (self.as_ptr() as usize).is_multiple_of(HUGE_PAGE_SIZE)
    }

    #[inline]
    pub fn len(&self) -> usize {
        match &self.storage {
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap { len, .. } => *len,
            BufferStorage::Vec(v) => v.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        match &self.storage {
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap { capacity, .. } => *capacity,
            BufferStorage::Vec(v) => v.capacity(),
        }
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        match &self.storage {
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap { ptr, .. } => ptr.as_ptr(),
            BufferStorage::Vec(v) => v.as_ptr(),
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match &self.storage {
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap { ptr, len, .. } => unsafe {
                std::slice::from_raw_parts(ptr.as_ptr(), *len)
            },
            BufferStorage::Vec(v) => v.as_slice(),
        }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        match &mut self.storage {
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap { ptr, len, .. } => unsafe {
                std::slice::from_raw_parts_mut(ptr.as_ptr(), *len)
            },
            BufferStorage::Vec(v) => v.as_mut_slice(),
        }
    }

    /// Resizes the logical length to `new_len`, zero-filling any newly exposed bytes.
    pub fn resize_zeroed(&mut self, new_len: usize) {
        if new_len > self.capacity() {
            self.grow(new_len);
        }
        match &mut self.storage {
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap { ptr, len, .. } => {
                if new_len > *len {
                    unsafe {
                        std::ptr::write_bytes(ptr.as_ptr().add(*len), 0, new_len - *len);
                    }
                }
                *len = new_len;
            }
            BufferStorage::Vec(v) => v.resize(new_len, 0),
        }
    }

    /// Appends `src` to the buffer, growing the backing storage if necessary.
    pub fn extend_from_slice(&mut self, src: &[u8]) {
        if src.is_empty() {
            return;
        }
        let needed = self.len().saturating_add(src.len());
        if needed > self.capacity() {
            self.grow(needed);
        }
        match &mut self.storage {
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap { ptr, len, .. } => {
                unsafe {
                    std::ptr::copy_nonoverlapping(src.as_ptr(), ptr.as_ptr().add(*len), src.len());
                }
                *len += src.len();
            }
            BufferStorage::Vec(v) => v.extend_from_slice(src),
        }
    }

    /// Resets logical length to zero without releasing the backing allocation.
    #[inline]
    pub fn clear(&mut self) {
        match &mut self.storage {
            #[cfg(target_os = "linux")]
            BufferStorage::Mmap { len, .. } => *len = 0,
            BufferStorage::Vec(v) => v.clear(),
        }
    }

    /// Copies the logical contents into an owned `Vec<u8>`.
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }

    fn grow(&mut self, min_capacity: usize) {
        let target = min_capacity.max(self.capacity().saturating_mul(2));
        match &mut self.storage {
            BufferStorage::Vec(v) if target < HUGE_PAGE_THRESHOLD => {
                v.reserve(target.saturating_sub(v.len()));
            }
            _ => {
                let mut next = Self::with_capacity(target);
                next.extend_from_slice(self.as_slice());
                *self = next;
            }
        }
    }
}

impl Drop for HugePageBuffer {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let BufferStorage::Mmap { ptr, capacity, .. } = self.storage {
            unsafe {
                let _ = libc::munmap(ptr.as_ptr().cast(), capacity);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn try_alloc_hugepage_mmap(min_capacity: usize) -> Option<BufferStorage> {
    let aligned_cap = min_capacity.checked_next_multiple_of(HUGE_PAGE_SIZE)?;
    // Over-allocate by one huge page so we can trim to an exact 2 MiB-aligned base address.
    let alloc_len = aligned_cap.checked_add(HUGE_PAGE_SIZE)?;

    let raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            alloc_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return None;
    }

    let base = raw as usize;
    let aligned = (base + HUGE_PAGE_SIZE - 1) & !(HUGE_PAGE_SIZE - 1);
    let prefix = aligned - base;
    let suffix = (base + alloc_len) - (aligned + aligned_cap);

    if prefix > 0 {
        unsafe {
            let _ = libc::munmap(raw, prefix);
        }
    }
    if suffix > 0 {
        unsafe {
            let _ = libc::munmap((aligned + aligned_cap) as *mut libc::c_void, suffix);
        }
    }

    let ptr = NonNull::new(aligned as *mut u8)?;
    let hugepage_advised =
        unsafe { libc::madvise(ptr.as_ptr().cast(), aligned_cap, libc::MADV_HUGEPAGE) == 0 };

    Some(BufferStorage::Mmap {
        ptr,
        capacity: aligned_cap,
        len: 0,
        hugepage_advised,
    })
}

/// Issues a best-effort `madvise(..., MADV_HUGEPAGE)` hint for a `Vec<T>`'s backing capacity
/// when `vec.capacity() * size_of::<T>() >= HUGE_PAGE_THRESHOLD`.
pub fn advise_hugepage_vec_capacity<T>(vec: &Vec<T>) -> bool {
    let byte_len = vec.capacity().saturating_mul(std::mem::size_of::<T>());
    if byte_len < HUGE_PAGE_THRESHOLD {
        return false;
    }
    advise_hugepage_raw(vec.as_ptr().cast(), byte_len)
}

#[cfg(target_os = "linux")]
fn advise_hugepage_raw(ptr: *const u8, byte_len: usize) -> bool {
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return false;
    }
    let page = page_size as usize;
    let start = ptr as usize;
    let end = start.saturating_add(byte_len);
    let aligned_start = (start + page - 1) & !(page - 1);
    let aligned_end = end & !(page - 1);
    if aligned_end <= aligned_start {
        return false;
    }
    let advise_len = aligned_end - aligned_start;
    unsafe {
        libc::madvise(
            aligned_start as *mut libc::c_void,
            advise_len,
            libc::MADV_HUGEPAGE,
        ) == 0
    }
}

#[cfg(not(target_os = "linux"))]
fn advise_hugepage_raw(_ptr: *const u8, _byte_len: usize) -> bool {
    false
}

/// Issues a best-effort `madvise(..., MADV_HUGEPAGE)` hint for the interior page-aligned
/// region of `slice` when its byte size is at least `HUGE_PAGE_THRESHOLD` (2 MiB).
/// Returns `true` if the kernel accepted the hint, or `false` otherwise.
pub fn advise_hugepage_slice<T>(slice: &[T]) -> bool {
    let byte_len = std::mem::size_of_val(slice);
    if byte_len < HUGE_PAGE_THRESHOLD {
        return false;
    }
    advise_hugepage_raw(slice.as_ptr().cast(), byte_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_buffer_uses_heap_vec() {
        let mut buf = HugePageBuffer::with_capacity(64 * 1024);
        assert_eq!(buf.backing(), BackingKind::HeapVec);
        assert!(!buf.is_hugepage_advised());
        buf.extend_from_slice(b"small-payload");
        assert_eq!(buf.as_slice(), b"small-payload");
    }

    #[test]
    fn large_buffer_alignment_integrity_and_drop_safety() {
        for round in 0..4u8 {
            let mut buf = HugePageBuffer::with_capacity(HUGE_PAGE_SIZE);
            assert!(buf.capacity() >= HUGE_PAGE_SIZE);
            #[cfg(target_os = "linux")]
            {
                assert_ne!(buf.backing(), BackingKind::HeapVec);
                assert!(buf.is_hugepage_aligned());
            }

            // Fill 2 MiB in chunks and verify every byte.
            let chunk = vec![0xA0u8.wrapping_add(round); 65_536];
            for _ in 0..(HUGE_PAGE_SIZE / chunk.len()) {
                buf.extend_from_slice(&chunk);
            }
            assert_eq!(buf.len(), HUGE_PAGE_SIZE);
            assert!(
                buf.as_slice()
                    .iter()
                    .all(|&b| b == 0xA0u8.wrapping_add(round))
            );

            // Grow past 2 MiB into 4 MiB and verify existing + new bytes remain intact.
            let tail = b"tail-after-growth";
            buf.extend_from_slice(tail);
            assert_eq!(buf.len(), HUGE_PAGE_SIZE + tail.len());
            assert!(buf.capacity() >= 2 * HUGE_PAGE_SIZE);
            #[cfg(target_os = "linux")]
            assert!(buf.is_hugepage_aligned());
            assert_eq!(&buf.as_slice()[HUGE_PAGE_SIZE..], tail);
            assert_eq!(buf.as_slice()[0], 0xA0u8.wrapping_add(round));

            buf.clear();
            assert!(buf.is_empty());
        }
    }

    #[test]
    fn advise_hugepage_slice_skips_small_and_handles_large() {
        let small = vec![0u8; 4096];
        assert!(!advise_hugepage_slice(&small));

        let large = vec![1u8; HUGE_PAGE_SIZE + 4096];
        let advised = advise_hugepage_slice(&large);
        #[cfg(not(target_os = "linux"))]
        assert!(!advised);
        #[cfg(target_os = "linux")]
        let _ = advised; // May be true or false depending on container THP policy; must not fail.
        assert_eq!(large[0], 1);
        assert_eq!(large[HUGE_PAGE_SIZE], 1);
    }
}
