use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::fmt;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::ptr::NonNull;

/// Sector/page alignment used for `O_DIRECT` and `io_uring` registered fixed buffers.
pub const DIRECT_IO_ALIGN: usize = 4096;

/// Size of the registered fixed I/O buffer (1 MiB, multiple of 4096).
pub const FIXED_BUF_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalBackendKind {
    IoUringSqpoll,
    IoUring,
    PwriteFdatasync,
}

impl fmt::Display for WalBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IoUringSqpoll => write!(f, "io_uring_sqpoll"),
            Self::IoUring => write!(f, "io_uring"),
            Self::PwriteFdatasync => write!(f, "pwrite_fdatasync"),
        }
    }
}

/// Page-aligned owned buffer suitable for `O_DIRECT` and `io_uring` `WriteFixed`.
pub struct AlignedBuffer {
    ptr: NonNull<u8>,
    len: usize,
    layout: Layout,
}

// SAFETY: `AlignedBuffer` owns its heap allocation exclusively with no shared aliasing.
unsafe impl Send for AlignedBuffer {}

impl AlignedBuffer {
    pub fn new(len: usize) -> io::Result<Self> {
        let aligned_len = len.max(DIRECT_IO_ALIGN).div_ceil(DIRECT_IO_ALIGN) * DIRECT_IO_ALIGN;
        let layout = Layout::from_size_align(aligned_len, DIRECT_IO_ALIGN)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw)
            .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "aligned alloc failed"))?;
        Ok(Self {
            ptr,
            len: aligned_len,
            layout,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

/// Pre-allocates `len` bytes starting at `offset` using Linux `fallocate(2)` so subsequent
/// `fdatasync` commits do not flush inode-size metadata. Returns `true` if preallocation succeeded.
pub fn try_fallocate_extend(file: &File, offset: u64, len: u64) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // mode = 0: allocate zero-initialized blocks and update file size upfront
        let ret = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                0,
                offset as libc::off_t,
                len as libc::off_t,
            )
        };
        ret == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, offset, len);
        false
    }
}

/// Default fixed-size WAL segment pre-zeroing chunk.
/// Uses 8 MiB in release builds to amortize extent allocation, and 256 KiB in debug/test builds.
#[cfg(not(debug_assertions))]
pub const DEFAULT_PREALLOC_CHUNK_BYTES: u64 = 8 * 1024 * 1024;
#[cfg(debug_assertions)]
pub const DEFAULT_PREALLOC_CHUNK_BYTES: u64 = 256 * 1024;

const ZERO_CHUNK_BYTES: usize = 256 * 1024;
static ZERO_CHUNK: [u8; ZERO_CHUNK_BYTES] = [0u8; ZERO_CHUNK_BYTES];

/// Pre-allocates and writes real zero bytes from `offset` for `len` bytes, then flushes data.
/// Writing zeros converts ext4/XFS unwritten extents to initialized extents up front so
/// subsequent `fdatasync` WAL commits avoid journal metadata transactions.
pub fn prezero_extend(file: &File, offset: u64, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    let _ = try_fallocate_extend(file, offset, len);
    let mut pos = offset;
    let end = offset.saturating_add(len);
    while pos < end {
        let chunk = ((end - pos) as usize).min(ZERO_CHUNK_BYTES);
        file.write_all_at(&ZERO_CHUNK[..chunk], pos)?;
        pos += chunk as u64;
    }
    file.sync_data()?;
    Ok(())
}

/// Best-effort Linux thread tuning for the dedicated WAL writer thread:
/// sets PR_SET_TIMERSLACK = 1 ns and optionally pins to a dedicated CPU core.
pub fn tune_wal_writer_thread(pin_core: bool) -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        unsafe {
            let _ = libc::prctl(libc::PR_SET_TIMERSLACK, 1, 0, 0, 0);
        }
        if !pin_core {
            return None;
        }
        let ncpus = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        if ncpus < 2 {
            return None;
        }
        let target_cpu = ncpus - 1;
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_ZERO(&mut set);
            libc::CPU_SET(target_cpu, &mut set);
            let r = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
            if r == 0 {
                return Some(target_cpu);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pin_core;
        None
    }
}

/// Probes whether `O_DIRECT` is supported on the filesystem hosting `path`.
/// Returns an opened `O_DIRECT` file handle on success, or `None` on unsupported filesystems
/// (such as tmpfs) or non-Linux platforms.
pub fn probe_direct_io(path: &Path) -> Option<File> {
    #[cfg(target_os = "linux")]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_DIRECT)
            .open(path)
            .ok()?;

        // Verify the filesystem actually accepts aligned O_DIRECT I/O.
        let mut probe_buf = AlignedBuffer::new(DIRECT_IO_ALIGN).ok()?;
        let _ = file.read_at(probe_buf.as_mut_slice(), 0).ok()?;
        Some(file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

/// Probes whether Linux `pwritev2` / `io_uring` `RWF_DSYNC` is supported on `file`.
pub fn probe_rwf_dsync(file: &File) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let iov = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        };
        let ret = unsafe { libc::pwritev2(file.as_raw_fd(), &iov, 1, 0, libc::RWF_DSYNC) };
        ret >= 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        false
    }
}

#[cfg(target_os = "linux")]
struct DirectIoState {
    file: File,
    tail_sector: [u8; DIRECT_IO_ALIGN],
}

#[cfg(target_os = "linux")]
impl DirectIoState {
    fn new(direct_file: File, buffered_file: &File, valid_offset: u64) -> Self {
        let mut state = Self {
            file: direct_file,
            tail_sector: [0u8; DIRECT_IO_ALIGN],
        };
        state.sync_tail_from_file(buffered_file, valid_offset);
        state
    }

    fn sync_tail_from_file(&mut self, buffered_file: &File, offset: u64) {
        self.tail_sector.fill(0);
        let in_sector = (offset as usize) & (DIRECT_IO_ALIGN - 1);
        if in_sector == 0 {
            return;
        }
        let aligned_off = offset & !(DIRECT_IO_ALIGN as u64 - 1);
        let _ = buffered_file.read_exact_at(&mut self.tail_sector[..in_sector], aligned_off);
    }
}

enum BackendImpl {
    #[cfg(target_os = "linux")]
    IoUring {
        ring: Box<io_uring::IoUring>,
        kind: WalBackendKind,
        fixed_buf: Option<AlignedBuffer>,
    },
    Pwrite,
}

pub struct WalIoBackend {
    inner: BackendImpl,
    rwf_dsync: bool,
    #[cfg(target_os = "linux")]
    direct: Option<DirectIoState>,
    #[cfg(target_os = "linux")]
    direct_staging: Option<AlignedBuffer>,
}

impl WalIoBackend {
    /// Probes the best available WAL I/O backend at runtime, never panicking or failing if
    /// `io_uring`, fixed buffers, `RWF_DSYNC`, or `O_DIRECT` are restricted by seccomp,
    /// container policy, filesystem, or kernel version.
    /// Probes the best available WAL I/O backend with default options (fixed buffers enabled,
    /// buffered I/O).
    pub fn probe(enable_io_uring: bool, prefer_sqpoll: bool) -> Self {
        #[cfg(target_os = "linux")]
        if enable_io_uring {
            let mut ring_opt = None;
            let mut kind = WalBackendKind::IoUring;
            if prefer_sqpoll
                && let Ok(ring) = io_uring::IoUring::builder().setup_sqpoll(500).build(16)
            {
                ring_opt = Some(ring);
                kind = WalBackendKind::IoUringSqpoll;
            }
            if ring_opt.is_none()
                && let Ok(ring) = io_uring::IoUring::new(16)
            {
                ring_opt = Some(ring);
                kind = WalBackendKind::IoUring;
            }
            if let Some(ring) = ring_opt {
                let fixed_buf = Self::try_register_fixed_buf(&ring);
                return Self {
                    inner: BackendImpl::IoUring {
                        ring: Box::new(ring),
                        kind,
                        fixed_buf,
                    },
                    rwf_dsync: false,
                    direct: None,
                    direct_staging: None,
                };
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (enable_io_uring, prefer_sqpoll);
        Self {
            inner: BackendImpl::Pwrite,
            rwf_dsync: false,
            #[cfg(target_os = "linux")]
            direct: None,
            #[cfg(target_os = "linux")]
            direct_staging: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn probe_with_options(
        enable_io_uring: bool,
        prefer_sqpoll: bool,
        enable_fixed_buffers: bool,
        enable_direct_io: bool,
        wal_path: &Path,
        buffered_file: &File,
        valid_offset: u64,
    ) -> Self {
        let rwf_dsync = probe_rwf_dsync(buffered_file);

        #[cfg(target_os = "linux")]
        let direct = if enable_direct_io {
            probe_direct_io(wal_path).map(|df| DirectIoState::new(df, buffered_file, valid_offset))
        } else {
            None
        };

        #[cfg(target_os = "linux")]
        if enable_io_uring {
            let mut ring_opt = None;
            let mut kind = WalBackendKind::IoUring;
            if prefer_sqpoll
                && let Ok(ring) = io_uring::IoUring::builder().setup_sqpoll(500).build(16)
            {
                ring_opt = Some(ring);
                kind = WalBackendKind::IoUringSqpoll;
            }
            if ring_opt.is_none()
                && let Ok(ring) = io_uring::IoUring::new(16)
            {
                ring_opt = Some(ring);
                kind = WalBackendKind::IoUring;
            }

            if let Some(ring) = ring_opt {
                let fixed_buf = if enable_fixed_buffers {
                    Self::try_register_fixed_buf(&ring)
                } else {
                    None
                };
                let direct_staging = if direct.is_some() && fixed_buf.is_none() {
                    AlignedBuffer::new(FIXED_BUF_BYTES).ok()
                } else {
                    None
                };
                return Self {
                    inner: BackendImpl::IoUring {
                        ring: Box::new(ring),
                        kind,
                        fixed_buf,
                    },
                    rwf_dsync,
                    direct,
                    direct_staging,
                };
            }
        }

        #[cfg(not(target_os = "linux"))]
        let _ = (
            enable_io_uring,
            prefer_sqpoll,
            enable_fixed_buffers,
            enable_direct_io,
            wal_path,
            valid_offset,
        );

        #[cfg(target_os = "linux")]
        let direct_staging = if direct.is_some() {
            AlignedBuffer::new(FIXED_BUF_BYTES).ok()
        } else {
            None
        };

        Self {
            inner: BackendImpl::Pwrite,
            rwf_dsync,
            #[cfg(target_os = "linux")]
            direct,
            #[cfg(target_os = "linux")]
            direct_staging,
        }
    }

    #[cfg(target_os = "linux")]
    fn try_register_fixed_buf(ring: &io_uring::IoUring) -> Option<AlignedBuffer> {
        let mut buf = AlignedBuffer::new(FIXED_BUF_BYTES).ok()?;
        let iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let res = unsafe { ring.submitter().register_buffers(&[iov]) };
        if res.is_ok() { Some(buf) } else { None }
    }

    pub fn kind(&self) -> WalBackendKind {
        match &self.inner {
            #[cfg(target_os = "linux")]
            BackendImpl::IoUring { kind, .. } => *kind,
            BackendImpl::Pwrite => WalBackendKind::PwriteFdatasync,
        }
    }

    pub fn has_fixed_buffers(&self) -> bool {
        match &self.inner {
            #[cfg(target_os = "linux")]
            BackendImpl::IoUring { fixed_buf, .. } => fixed_buf.is_some(),
            BackendImpl::Pwrite => false,
        }
    }

    pub fn has_direct_io(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.direct.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    pub fn has_rwf_dsync(&self) -> bool {
        self.rwf_dsync
    }

    /// Re-opens the `O_DIRECT` file handle and re-syncs the tail sector after WAL compaction.
    pub fn on_wal_replaced(&mut self, wal_path: &Path, buffered_file: &File, new_offset: u64) {
        #[cfg(target_os = "linux")]
        {
            if self.direct.is_some() {
                self.direct = probe_direct_io(wal_path)
                    .map(|df| DirectIoState::new(df, buffered_file, new_offset));
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (wal_path, buffered_file, new_offset);
    }

    /// Writes `data` at exact file `offset` and optionally performs durable sync.
    /// Uses `io_uring` `WriteFixed` + `RWF_DSYNC` (or linked `Fsync(DATASYNC)`), and sector-aligned
    /// `O_DIRECT` when active, with automatic fallback on unsupported filesystems/kernels.
    pub fn write_and_sync(
        &mut self,
        file: &File,
        offset: u64,
        data: &[u8],
        sync: bool,
    ) -> io::Result<()> {
        if data.is_empty() {
            if sync {
                file.sync_data()?;
            }
            return Ok(());
        }

        #[cfg(target_os = "linux")]
        if self.direct.is_some() {
            match self.write_direct_aligned(offset, data, sync) {
                Ok(()) => return Ok(()),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                    ) =>
                {
                    // Transparent runtime fallback to buffered I/O if O_DIRECT is rejected.
                    self.direct = None;
                }
                Err(err) => return Err(err),
            }
        }

        self.write_buffered(file, offset, data, sync)
    }

    #[cfg(target_os = "linux")]
    fn write_direct_aligned(&mut self, offset: u64, data: &[u8], sync: bool) -> io::Result<()> {
        let in_sector = (offset as usize) & (DIRECT_IO_ALIGN - 1);
        let aligned_off = offset & !(DIRECT_IO_ALIGN as u64 - 1);
        let total = in_sector + data.len();
        let aligned_len = total.div_ceil(DIRECT_IO_ALIGN) * DIRECT_IO_ALIGN;

        // Prepare aligned write buffer and compute updated tail sector.
        let mut new_tail = [0u8; DIRECT_IO_ALIGN];
        let new_in_sector = total & (DIRECT_IO_ALIGN - 1);

        let direct_state = self.direct.as_ref().expect("direct checked above");
        let direct_fd = std::os::fd::AsRawFd::as_raw_fd(&direct_state.file);

        let write_result = match &mut self.inner {
            BackendImpl::IoUring {
                ring,
                fixed_buf: Some(fbuf),
                ..
            } if aligned_len <= fbuf.len() => {
                let slice = fbuf.as_mut_slice();
                slice[..in_sector].copy_from_slice(&direct_state.tail_sector[..in_sector]);
                slice[in_sector..total].copy_from_slice(data);
                slice[total..aligned_len].fill(0);
                if new_in_sector > 0 {
                    let tail_base = total - new_in_sector;
                    new_tail[..new_in_sector]
                        .copy_from_slice(&slice[tail_base..tail_base + new_in_sector]);
                }
                Self::submit_uring_write_fixed(
                    ring,
                    direct_fd,
                    fbuf.as_ptr(),
                    aligned_len,
                    aligned_off,
                    sync,
                    self.rwf_dsync,
                )
            }
            _ => {
                let mut tmp_holder: Option<AlignedBuffer>;
                let staging = if let Some(buf) = self.direct_staging.as_mut()
                    && aligned_len <= buf.len()
                {
                    buf
                } else {
                    tmp_holder = Some(AlignedBuffer::new(aligned_len)?);
                    tmp_holder.as_mut().unwrap()
                };
                let slice = staging.as_mut_slice();
                slice[..in_sector].copy_from_slice(&direct_state.tail_sector[..in_sector]);
                slice[in_sector..total].copy_from_slice(data);
                slice[total..aligned_len].fill(0);
                if new_in_sector > 0 {
                    let tail_base = total - new_in_sector;
                    new_tail[..new_in_sector]
                        .copy_from_slice(&slice[tail_base..tail_base + new_in_sector]);
                }
                match &mut self.inner {
                    BackendImpl::IoUring { ring, .. } => Self::submit_uring_write_slice(
                        ring,
                        direct_fd,
                        &slice[..aligned_len],
                        aligned_off,
                        sync,
                        self.rwf_dsync,
                    ),
                    BackendImpl::Pwrite => Self::pwrite_with_sync(
                        &direct_state.file,
                        &slice[..aligned_len],
                        aligned_off,
                        sync,
                        self.rwf_dsync,
                    ),
                }
            }
        };

        write_result?;
        if let Some(ds) = self.direct.as_mut() {
            ds.tail_sector = new_tail;
        }
        Ok(())
    }

    fn write_buffered(
        &mut self,
        file: &File,
        offset: u64,
        data: &[u8],
        sync: bool,
    ) -> io::Result<()> {
        match &mut self.inner {
            #[cfg(target_os = "linux")]
            BackendImpl::IoUring {
                ring, fixed_buf, ..
            } => {
                use std::os::fd::AsRawFd;
                let raw_fd = file.as_raw_fd();
                if let Some(fbuf) = fixed_buf
                    && data.len() <= fbuf.len()
                {
                    fbuf.as_mut_slice()[..data.len()].copy_from_slice(data);
                    return Self::submit_uring_write_fixed(
                        ring,
                        raw_fd,
                        fbuf.as_ptr(),
                        data.len(),
                        offset,
                        sync,
                        self.rwf_dsync,
                    );
                }
                Self::submit_uring_write_slice(ring, raw_fd, data, offset, sync, self.rwf_dsync)
            }
            BackendImpl::Pwrite => Self::pwrite_with_sync(file, data, offset, sync, self.rwf_dsync),
        }
    }

    fn pwrite_with_sync(
        file: &File,
        data: &[u8],
        offset: u64,
        sync: bool,
        rwf_dsync: bool,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if sync && rwf_dsync {
            use std::os::fd::AsRawFd;
            let mut written = 0usize;
            while written < data.len() {
                let rem = &data[written..];
                let iov = libc::iovec {
                    iov_base: rem.as_ptr() as *mut libc::c_void,
                    iov_len: rem.len(),
                };
                let ret = unsafe {
                    libc::pwritev2(
                        file.as_raw_fd(),
                        &iov,
                        1,
                        (offset + written as u64) as libc::off_t,
                        libc::RWF_DSYNC,
                    )
                };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS)) {
                        break;
                    }
                    return Err(err);
                }
                if ret == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "pwritev2 returned 0",
                    ));
                }
                written += ret as usize;
            }
            if written == data.len() {
                return Ok(());
            }
            file.write_all_at(&data[written..], offset + written as u64)?;
            file.sync_data()?;
            return Ok(());
        }

        #[cfg(not(target_os = "linux"))]
        let _ = rwf_dsync;

        file.write_all_at(data, offset)?;
        if sync {
            file.sync_data()?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn submit_uring_write_fixed(
        ring: &mut io_uring::IoUring,
        raw_fd: std::os::fd::RawFd,
        buf_ptr: *const u8,
        len: usize,
        offset: u64,
        sync: bool,
        rwf_dsync: bool,
    ) -> io::Result<()> {
        use io_uring::{opcode, squeue, types};

        let fd = types::Fd(raw_fd);
        let mut written = 0usize;
        while written < len {
            let chunk_len = (len - written).min(u32::MAX as usize);
            let is_last = written + chunk_len == len;
            let do_sync = sync && is_last;
            let chunk_ptr = unsafe { buf_ptr.add(written) };

            let mut write_op = opcode::WriteFixed::new(fd, chunk_ptr, chunk_len as u32, 0)
                .offset(offset + written as u64);
            let use_inline_dsync = do_sync && rwf_dsync;
            if use_inline_dsync {
                write_op = write_op.rw_flags(libc::RWF_DSYNC);
            }
            let write_e = write_op.build().user_data(1);

            let expected_cqes = if do_sync && !use_inline_dsync {
                let write_linked = write_e.flags(squeue::Flags::IO_LINK);
                let fsync_e = opcode::Fsync::new(fd)
                    .flags(types::FsyncFlags::DATASYNC)
                    .build()
                    .user_data(2);
                unsafe {
                    let mut sq = ring.submission();
                    sq.push(&write_linked)
                        .map_err(|_| io::Error::other("io_uring SQ full"))?;
                    sq.push(&fsync_e)
                        .map_err(|_| io::Error::other("io_uring SQ full"))?;
                }
                2
            } else {
                unsafe {
                    ring.submission()
                        .push(&write_e)
                        .map_err(|_| io::Error::other("io_uring SQ full"))?;
                }
                1
            };

            ring.submit_and_wait(expected_cqes)?;

            let mut write_res: Option<i32> = None;
            let mut fsync_res: Option<i32> = None;
            {
                let mut cq = ring.completion();
                for cqe in &mut cq {
                    match cqe.user_data() {
                        1 => write_res = Some(cqe.result()),
                        2 => fsync_res = Some(cqe.result()),
                        _ => {}
                    }
                }
            }

            let wr = write_res.ok_or_else(|| io::Error::other("missing write CQE"))?;
            if wr < 0 {
                return Err(io::Error::from_raw_os_error(-wr));
            }
            if wr == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "io_uring WriteFixed returned 0",
                ));
            }
            written += wr as usize;

            if let Some(fr) = fsync_res
                && fr < 0
            {
                return Err(io::Error::from_raw_os_error(-fr));
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn submit_uring_write_slice(
        ring: &mut io_uring::IoUring,
        raw_fd: std::os::fd::RawFd,
        data: &[u8],
        offset: u64,
        sync: bool,
        rwf_dsync: bool,
    ) -> io::Result<()> {
        use io_uring::{opcode, squeue, types};

        let fd = types::Fd(raw_fd);
        let mut written = 0usize;
        while written < data.len() {
            let remaining = &data[written..];
            let chunk_len = remaining.len().min(u32::MAX as usize);
            let is_last = written + chunk_len == data.len();
            let do_sync = sync && is_last;

            let mut write_op = opcode::Write::new(fd, remaining.as_ptr(), chunk_len as u32)
                .offset(offset + written as u64);
            let use_inline_dsync = do_sync && rwf_dsync;
            if use_inline_dsync {
                write_op = write_op.rw_flags(libc::RWF_DSYNC);
            }
            let write_e = write_op.build().user_data(1);

            let expected_cqes = if do_sync && !use_inline_dsync {
                let write_linked = write_e.flags(squeue::Flags::IO_LINK);
                let fsync_e = opcode::Fsync::new(fd)
                    .flags(types::FsyncFlags::DATASYNC)
                    .build()
                    .user_data(2);
                unsafe {
                    let mut sq = ring.submission();
                    sq.push(&write_linked)
                        .map_err(|_| io::Error::other("io_uring SQ full"))?;
                    sq.push(&fsync_e)
                        .map_err(|_| io::Error::other("io_uring SQ full"))?;
                }
                2
            } else {
                unsafe {
                    ring.submission()
                        .push(&write_e)
                        .map_err(|_| io::Error::other("io_uring SQ full"))?;
                }
                1
            };

            ring.submit_and_wait(expected_cqes)?;

            let mut write_res: Option<i32> = None;
            let mut fsync_res: Option<i32> = None;
            {
                let mut cq = ring.completion();
                for cqe in &mut cq {
                    match cqe.user_data() {
                        1 => write_res = Some(cqe.result()),
                        2 => fsync_res = Some(cqe.result()),
                        _ => {}
                    }
                }
            }

            let wr = write_res.ok_or_else(|| io::Error::other("missing write CQE"))?;
            if wr < 0 {
                return Err(io::Error::from_raw_os_error(-wr));
            }
            if wr == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "io_uring write returned 0",
                ));
            }
            written += wr as usize;

            if let Some(fr) = fsync_res
                && fr < 0
            {
                return Err(io::Error::from_raw_os_error(-fr));
            }
        }
        Ok(())
    }
}
