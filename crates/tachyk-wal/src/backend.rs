use std::fmt;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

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

pub enum WalIoBackend {
    #[cfg(target_os = "linux")]
    IoUring {
        ring: Box<io_uring::IoUring>,
        kind: WalBackendKind,
    },
    Pwrite,
}

impl WalIoBackend {
    /// Probes the best available WAL I/O backend at runtime, never panicking or failing if
    /// `io_uring` is restricted by seccomp, container policy, or kernel version.
    pub fn probe(enable_io_uring: bool, prefer_sqpoll: bool) -> Self {
        #[cfg(target_os = "linux")]
        if enable_io_uring {
            if prefer_sqpoll
                && let Ok(ring) = io_uring::IoUring::builder().setup_sqpoll(500).build(16)
            {
                return Self::IoUring {
                    ring: Box::new(ring),
                    kind: WalBackendKind::IoUringSqpoll,
                };
            }
            if let Ok(ring) = io_uring::IoUring::new(16) {
                return Self::IoUring {
                    ring: Box::new(ring),
                    kind: WalBackendKind::IoUring,
                };
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (enable_io_uring, prefer_sqpoll);
        Self::Pwrite
    }

    pub fn kind(&self) -> WalBackendKind {
        match self {
            #[cfg(target_os = "linux")]
            Self::IoUring { kind, .. } => *kind,
            Self::Pwrite => WalBackendKind::PwriteFdatasync,
        }
    }

    /// Writes `data` at exact file `offset` and optionally performs `fdatasync`.
    /// On `io_uring`, submits a linked `Write + Fsync(DATASYNC)` SQE pair in a single enter!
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

        match self {
            #[cfg(target_os = "linux")]
            Self::IoUring { ring, .. } => {
                use io_uring::{opcode, squeue, types};
                use std::os::fd::AsRawFd;

                let fd = types::Fd(file.as_raw_fd());
                let mut written = 0usize;
                while written < data.len() {
                    let remaining = &data[written..];
                    let chunk_len = remaining.len().min(u32::MAX as usize);
                    let is_last = written + chunk_len == data.len();
                    let do_sync = sync && is_last;

                    let write_e = opcode::Write::new(fd, remaining.as_ptr(), chunk_len as u32)
                        .offset(offset + written as u64)
                        .build()
                        .user_data(1);

                    let expected_cqes = if do_sync {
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
            Self::Pwrite => {
                file.write_all_at(data, offset)?;
                if sync {
                    file.sync_data()?;
                }
                Ok(())
            }
        }
    }
}
