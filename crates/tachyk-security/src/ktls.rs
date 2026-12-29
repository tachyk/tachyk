//! Linux Kernel TLS (kTLS) offload for `rustls` + `tokio-rustls` streams.
//!
//! In non-FIPS builds on Linux kernels with the `tls` TCP Upper Layer Protocol
//! (`CONFIG_TLS=y` / `modprobe tls`, Linux >= 5.2 for TLS 1.3 AES-GCM and >= 5.11
//! for ChaCha20-Poly1305), symmetric record encryption and decryption (`TLS_TX` /
//! `TLS_RX`) can be handed off to the kernel after `rustls` completes the TLS
//! handshake in userspace.
//!
//! In FIPS 140-3 builds (`--features fips` / `--features fips-module`), kTLS is
//! unconditionally disabled at compile time and runtime so all cryptographic
//! operations stay inside the validated userspace cryptographic module.
//!
//! References:
//! - Linux Kernel TLS documentation (`Documentation/networking/tls.rst`)
//! - RFC 8446 (TLS 1.3 record layer and post-handshake messages)

use std::fmt;
use std::io;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[cfg(all(target_os = "linux", not(feature = "fips")))]
use std::os::unix::io::AsRawFd;

/// Operator-facing kTLS offload mode (`--ktls off|auto|on`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KtlsMode {
    /// Keep all TLS record encryption/decryption in userspace `rustls`.
    #[default]
    Off,
    /// Probe the kernel at runtime and offload supported connections to kTLS in
    /// non-FIPS builds, falling back automatically to userspace `rustls`.
    Auto,
    /// Require Linux kTLS support at startup (fails fast on FIPS builds or kernels
    /// without `tls` ULP); still falls back per-connection if a peer negotiates an
    /// unsupported cipher suite.
    On,
}

impl KtlsMode {
    /// Returns true when TLS connections should use the raw TCP socket for kernel TLS.
    /// Kernel TLS owns the socket reads, so these connections bypass io_uring receive.
    pub fn uses_direct_kernel_socket(self) -> bool {
        self != Self::Off && KtlsCapabilities::probe().any_supported()
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::On => "on",
        }
    }

    /// Validates the requested mode against compile-time FIPS policy and runtime
    /// kernel capabilities, returning the effective mode to use.
    pub fn validate_startup(self, caps: KtlsCapabilities) -> Result<Self, String> {
        if cfg!(feature = "fips") {
            return match self {
                Self::On => Err(
                    "--ktls=on is forbidden in FIPS 140-3 builds; TLS must remain in the validated userspace cryptographic module"
                        .to_string(),
                ),
                Self::Auto | Self::Off => Ok(Self::Off),
            };
        }
        match self {
            Self::Off => Ok(Self::Off),
            Self::Auto => {
                if caps.any_supported() {
                    Ok(Self::Auto)
                } else {
                    Ok(Self::Off)
                }
            }
            Self::On => {
                if caps.any_supported() {
                    Ok(Self::On)
                } else {
                    Err(
                        "--ktls=on requested, but Linux kernel TLS ULP or supported cipher suites are unavailable (ensure Linux >= 5.2 and run `modprobe tls`)"
                            .to_string(),
                    )
                }
            }
        }
    }
}

impl fmt::Display for KtlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KtlsMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "false" | "0" | "disabled" => Ok(Self::Off),
            "auto" => Ok(Self::Auto),
            "on" | "true" | "1" | "enabled" => Ok(Self::On),
            other => Err(format!(
                "invalid --ktls mode '{other}' (expected one of: off, auto, on)"
            )),
        }
    }
}

/// Logical tachyk transport component for Prometheus metrics attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KtlsComponent {
    Api = 0,
    K8sApi = 1,
    RaftServer = 2,
    RaftClient = 3,
}

impl KtlsComponent {
    const ALL: [Self; 4] = [Self::Api, Self::K8sApi, Self::RaftServer, Self::RaftClient];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::K8sApi => "k8s_api",
            Self::RaftServer => "raft_server",
            Self::RaftClient => "raft_client",
        }
    }

    const fn idx(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherBucket {
    Aes128Gcm = 0,
    Aes256Gcm = 1,
    ChaCha20Poly1305 = 2,
}

impl CipherBucket {
    const ALL: [Self; 3] = [Self::Aes128Gcm, Self::Aes256Gcm, Self::ChaCha20Poly1305];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes_128_gcm",
            Self::Aes256Gcm => "aes_256_gcm",
            Self::ChaCha20Poly1305 => "chacha20_poly1305",
        }
    }

    const fn idx(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FallbackReason {
    Disabled = 0,
    Fips = 1,
    KernelUnsupported = 2,
    CipherUnsupported = 3,
    SetupError = 4,
}

impl FallbackReason {
    const ALL: [Self; 5] = [
        Self::Disabled,
        Self::Fips,
        Self::KernelUnsupported,
        Self::CipherUnsupported,
        Self::SetupError,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Fips => "fips",
            Self::KernelUnsupported => "kernel_unsupported",
            Self::CipherUnsupported => "cipher_unsupported",
            Self::SetupError => "setup_error",
        }
    }

    const fn idx(self) -> usize {
        self as usize
    }
}

struct KtlsMetricsInner {
    offloaded: [[AtomicU64; 3]; 4],
    fallbacks: [[AtomicU64; 5]; 4],
    active: [AtomicU64; 4],
}

impl KtlsMetricsInner {
    const fn new() -> Self {
        Self {
            offloaded: [
                [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
                [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
                [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
                [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            ],
            fallbacks: [
                [
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                ],
                [
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                ],
                [
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                ],
                [
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                ],
            ],
            active: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
        }
    }
}

static KTLS_METRICS: KtlsMetricsInner = KtlsMetricsInner::new();

#[cfg(all(target_os = "linux", not(feature = "fips")))]
fn record_offloaded(component: KtlsComponent, cipher: CipherBucket) {
    KTLS_METRICS.offloaded[component.idx()][cipher.idx()].fetch_add(1, Ordering::Relaxed);
    KTLS_METRICS.active[component.idx()].fetch_add(1, Ordering::Relaxed);
}

#[cfg(all(target_os = "linux", not(feature = "fips")))]
fn record_active_dec(component: KtlsComponent) {
    KTLS_METRICS.active[component.idx()].fetch_sub(1, Ordering::Relaxed);
}

fn record_fallback(component: KtlsComponent, reason: FallbackReason) {
    KTLS_METRICS.fallbacks[component.idx()][reason.idx()].fetch_add(1, Ordering::Relaxed);
}

/// Snapshot of global kTLS counters for tests and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KtlsMetricsSnapshot {
    pub offloaded_total: u64,
    pub fallback_total: u64,
    pub active_connections: u64,
}

/// Returns a snapshot of kTLS counters for a single component.
pub fn metrics_snapshot(component: KtlsComponent) -> KtlsMetricsSnapshot {
    let idx = component.idx();
    let offloaded_total = KTLS_METRICS.offloaded[idx]
        .iter()
        .map(|c| c.load(Ordering::Relaxed))
        .sum();
    let fallback_total = KTLS_METRICS.fallbacks[idx]
        .iter()
        .map(|c| c.load(Ordering::Relaxed))
        .sum();
    let active_connections = KTLS_METRICS.active[idx].load(Ordering::Relaxed);
    KtlsMetricsSnapshot {
        offloaded_total,
        fallback_total,
        active_connections,
    }
}

/// Renders Prometheus exposition metrics (`tachyk_ktls_*`).
pub fn render_prometheus_metrics() -> String {
    use std::fmt::Write as _;

    let caps = KtlsCapabilities::probe();
    let mut out = String::with_capacity(1024);
    out.push_str(
        "# HELP tachyk_ktls_available Whether Linux kernel TLS (kTLS) ULP and at least one supported cipher are available (1=yes, 0=no).
",
    );
    out.push_str(
        "# TYPE tachyk_ktls_available gauge
",
    );
    let _ = writeln!(
        out,
        "tachyk_ktls_available {}",
        u8::from(caps.any_supported())
    );
    out.push_str(
        "# HELP tachyk_ktls_fips_blocked Whether kTLS is unconditionally disabled by a FIPS 140-3 build (1=blocked, 0=allowed).
",
    );
    out.push_str(
        "# TYPE tachyk_ktls_fips_blocked gauge
",
    );
    let _ = writeln!(
        out,
        "tachyk_ktls_fips_blocked {}",
        u8::from(caps.fips_blocked)
    );
    out.push_str(
        "# HELP tachyk_ktls_offloaded_connections_total Cumulative TLS connections offloaded to Linux kTLS.
",
    );
    out.push_str(
        "# TYPE tachyk_ktls_offloaded_connections_total counter
",
    );
    for comp in KtlsComponent::ALL {
        for cipher in CipherBucket::ALL {
            let val = KTLS_METRICS.offloaded[comp.idx()][cipher.idx()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "tachyk_ktls_offloaded_connections_total{{component=\"{}\",cipher=\"{}\"}} {val}",
                comp.as_str(),
                cipher.as_str()
            );
        }
    }
    out.push_str(
        "# HELP tachyk_ktls_fallback_connections_total Cumulative TLS connections kept in userspace rustls by reason.
",
    );
    out.push_str(
        "# TYPE tachyk_ktls_fallback_connections_total counter
",
    );
    for comp in KtlsComponent::ALL {
        for reason in FallbackReason::ALL {
            let val = KTLS_METRICS.fallbacks[comp.idx()][reason.idx()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "tachyk_ktls_fallback_connections_total{{component=\"{}\",reason=\"{}\"}} {val}",
                comp.as_str(),
                reason.as_str()
            );
        }
    }
    out.push_str(
        "# HELP tachyk_ktls_active_connections Currently open connections using Linux kTLS offload.
",
    );
    out.push_str(
        "# TYPE tachyk_ktls_active_connections gauge
",
    );
    for comp in KtlsComponent::ALL {
        let val = KTLS_METRICS.active[comp.idx()].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "tachyk_ktls_active_connections{{component=\"{}\"}} {val}",
            comp.as_str()
        );
    }
    out
}

/// Probed Linux kTLS ULP and per-cipher capabilities on the current host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KtlsCapabilities {
    pub linux_ulp_available: bool,
    pub fips_blocked: bool,
    pub tls13_aes_128_gcm: bool,
    pub tls13_aes_256_gcm: bool,
    pub tls13_chacha20_poly1305: bool,
    pub tls12_aes_128_gcm: bool,
    pub tls12_aes_256_gcm: bool,
    pub tls12_chacha20_poly1305: bool,
}

impl KtlsCapabilities {
    /// Probes Linux kTLS support once and caches the result for the process lifetime.
    pub fn probe() -> Self {
        static CACHED: OnceLock<KtlsCapabilities> = OnceLock::new();
        *CACHED.get_or_init(Self::probe_uncached)
    }

    /// Performs an uncached probe (useful in tests).
    pub fn probe_uncached() -> Self {
        if cfg!(feature = "fips") {
            return Self {
                fips_blocked: true,
                ..Self::default()
            };
        }
        #[cfg(all(target_os = "linux", not(feature = "fips")))]
        {
            linux_ffi::probe_kernel_ktls()
        }
        #[cfg(not(all(target_os = "linux", not(feature = "fips"))))]
        {
            Self::default()
        }
    }

    pub const fn any_supported(&self) -> bool {
        !self.fips_blocked
            && self.linux_ulp_available
            && (self.tls13_aes_128_gcm
                || self.tls13_aes_256_gcm
                || self.tls13_chacha20_poly1305
                || self.tls12_aes_128_gcm
                || self.tls12_aes_256_gcm
                || self.tls12_chacha20_poly1305)
    }

    /// Returns whether the probed kernel supports a negotiated `rustls` cipher suite.
    pub fn supports_suite(&self, suite: rustls::SupportedCipherSuite) -> bool {
        if !self.linux_ulp_available || self.fips_blocked {
            return false;
        }
        match suite.suite() {
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => self.tls13_aes_128_gcm,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => self.tls13_aes_256_gcm,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => self.tls13_chacha20_poly1305,
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => self.tls12_aes_128_gcm,
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => self.tls12_aes_256_gcm,
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
                self.tls12_chacha20_poly1305
            }
            _ => false,
        }
    }

    pub fn summary(&self) -> String {
        if self.fips_blocked {
            return "disabled (FIPS 140-3 build keeps TLS in userspace)".to_string();
        }
        if !self.linux_ulp_available {
            return "unavailable (kernel tls ULP not loaded)".to_string();
        }
        let mut ciphers = Vec::new();
        if self.tls13_aes_128_gcm {
            ciphers.push("TLS1.3-AES-128-GCM");
        }
        if self.tls13_aes_256_gcm {
            ciphers.push("TLS1.3-AES-256-GCM");
        }
        if self.tls13_chacha20_poly1305 {
            ciphers.push("TLS1.3-CHACHA20-POLY1305");
        }
        if self.tls12_aes_128_gcm {
            ciphers.push("TLS1.2-AES-128-GCM");
        }
        if self.tls12_aes_256_gcm {
            ciphers.push("TLS1.2-AES-256-GCM");
        }
        if self.tls12_chacha20_poly1305 {
            ciphers.push("TLS1.2-CHACHA20-POLY1305");
        }
        if ciphers.is_empty() {
            "unavailable (no supported kTLS ciphers)".to_string()
        } else {
            format!("available ({})", ciphers.join(", "))
        }
    }
}

/// Clones `cfg` with `enable_secret_extraction = true` (and `send_tls13_tickets = 0`)
/// when kTLS is enabled and supported in a non-FIPS build.
/// In FIPS builds or when `mode == KtlsMode::Off`, returns `cfg` unchanged.
pub fn prepare_server_config_for_ktls(
    cfg: &Arc<rustls::ServerConfig>,
    mode: KtlsMode,
) -> Arc<rustls::ServerConfig> {
    if cfg!(feature = "fips") || mode == KtlsMode::Off {
        return Arc::clone(cfg);
    }
    let caps = KtlsCapabilities::probe();
    if !caps.any_supported() {
        return Arc::clone(cfg);
    }
    let mut cloned = (**cfg).clone();
    cloned.enable_secret_extraction = true;
    cloned.send_tls13_tickets = 0;
    Arc::new(cloned)
}

/// Clones `cfg` with `enable_secret_extraction = true` when kTLS is enabled
/// and supported in a non-FIPS build.
/// In FIPS builds or when `mode == KtlsMode::Off`, returns `cfg` unchanged.
pub fn prepare_client_config_for_ktls(
    cfg: &Arc<rustls::ClientConfig>,
    mode: KtlsMode,
) -> Arc<rustls::ClientConfig> {
    if cfg!(feature = "fips") || mode == KtlsMode::Off {
        return Arc::clone(cfg);
    }
    let caps = KtlsCapabilities::probe();
    if !caps.any_supported() {
        return Arc::clone(cfg);
    }
    let mut cloned = (**cfg).clone();
    cloned.enable_secret_extraction = true;
    Arc::new(cloned)
}

/// Wrapper around an inner I/O stream that frames TLS records during the
/// `rustls` handshake (so `rustls` never over-reads a partial post-handshake
/// application-data record into its internal deframer before `SOL_TLS` is
/// installed) and can be corked to drain any already-decrypted plaintext.
pub struct CorkStream<IO> {
    inner: IO,
    corked: bool,
    record_framed: bool,
    hdr: [u8; 5],
    hdr_filled: usize,
    hdr_sent: usize,
    remaining_body: usize,
}

impl<IO> CorkStream<IO> {
    pub fn new(inner: IO) -> Self {
        Self::with_record_framing(inner, false)
    }

    fn with_record_framing(inner: IO, record_framed: bool) -> Self {
        Self {
            inner,
            corked: false,
            record_framed,
            hdr: [0u8; 5],
            hdr_filled: 0,
            hdr_sent: 0,
            remaining_body: 0,
        }
    }

    pub fn get_ref(&self) -> &IO {
        &self.inner
    }

    pub fn into_inner(self) -> IO {
        self.inner
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for CorkStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.corked || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();

        // Flush any buffered TLS header bytes first (also handles transition out of framing).
        if this.hdr_sent < this.hdr_filled {
            let avail = &this.hdr[this.hdr_sent..this.hdr_filled];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            this.hdr_sent += take;
            if this.hdr_sent == this.hdr_filled {
                this.hdr_filled = 0;
                this.hdr_sent = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if !this.record_framed {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        // If we are inside a TLS record body, read at most `remaining_body` bytes.
        if this.remaining_body > 0 {
            let max_len = this.remaining_body.min(buf.remaining());
            let mut limited = buf.take(max_len);
            let before = limited.filled().len();
            match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
                Poll::Ready(Ok(())) => {
                    let n = limited.filled().len() - before;
                    // SAFETY: `limited` wrote `n` initialized bytes into `buf`.
                    unsafe { buf.assume_init(n) };
                    buf.advance(n);
                    this.remaining_body -= n;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        // Read the 5-byte TLS record header before passing any bytes to rustls.
        while this.hdr_filled < 5 {
            let mut hbuf = ReadBuf::new(&mut this.hdr[this.hdr_filled..5]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut hbuf) {
                Poll::Ready(Ok(())) => {
                    let n = hbuf.filled().len();
                    if n == 0 {
                        // EOF mid-header: flush any partial bytes so rustls sees clean EOF/error.
                        if this.hdr_filled > 0 {
                            let take = this.hdr_filled.min(buf.remaining());
                            buf.put_slice(&this.hdr[..take]);
                            this.hdr_sent = take;
                            if this.hdr_sent == this.hdr_filled {
                                this.hdr_filled = 0;
                                this.hdr_sent = 0;
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.hdr_filled += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        // Parse TLS record header: type (0x14..=0x17), major version 0x03, length <= 18432.
        let rec_type = this.hdr[0];
        let major_ver = this.hdr[1];
        let rec_len = u16::from_be_bytes([this.hdr[3], this.hdr[4]]) as usize;
        if (0x14..=0x17).contains(&rec_type) && major_ver == 0x03 && rec_len <= 18_432 {
            this.remaining_body = rec_len;
        } else {
            // Non-TLS peer: disable framing and let rustls report its normal protocol error.
            this.record_framed = false;
        }

        let take = this.hdr_filled.min(buf.remaining());
        buf.put_slice(&this.hdr[..take]);
        this.hdr_sent = take;
        if this.hdr_sent == this.hdr_filled {
            this.hdr_filled = 0;
            this.hdr_sent = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for CorkStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A TCP stream whose TLS symmetric record encryption/decryption is offloaded to
/// the Linux kernel (`SOL_TLS`, `TLS_TX` + `TLS_RX`).
#[cfg(all(target_os = "linux", not(feature = "fips")))]
pub struct KtlsStream {
    inner: TcpStream,
    drained: Option<(usize, Vec<u8>)>,
    read_closed: bool,
    write_closed: bool,
    component: KtlsComponent,
}

#[cfg(all(target_os = "linux", not(feature = "fips")))]
impl KtlsStream {
    fn new(inner: TcpStream, drained: Option<Vec<u8>>, component: KtlsComponent) -> Self {
        Self {
            inner,
            drained: drained.map(|buf| (0, buf)),
            read_closed: false,
            write_closed: false,
            component,
        }
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.inner
    }
}

#[cfg(all(target_os = "linux", not(feature = "fips")))]
impl Drop for KtlsStream {
    fn drop(&mut self) {
        if !self.write_closed {
            let _ = linux_ffi::send_close_notify(self.inner.as_raw_fd());
        }
        record_active_dec(self.component);
    }
}

#[cfg(all(target_os = "linux", not(feature = "fips")))]
impl AsyncRead for KtlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_closed || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if let Some((offset, data)) = self.drained.as_mut() {
            let rem = &data[*offset..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            *offset += take;
            if *offset >= data.len() {
                self.drained = None;
            }
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Err(e)) if e.raw_os_error() == Some(libc::EIO) => {
                    // Linux kTLS returns EIO on read(2) when the next record is a
                    // non-application-data TLS control record (alert, handshake, CCS).
                    let fd = self.inner.as_raw_fd();
                    let mut ctrl = vec![0u8; 16 * 1024];
                    match linux_ffi::recv_tls_record(fd, &mut ctrl) {
                        Ok((linux_ffi::TLS_RECORD_TYPE_ALERT, n)) => {
                            let is_close_notify = (n == 1) || (n >= 2 && ctrl[1] == 0);
                            self.read_closed = true;
                            if is_close_notify {
                                return Poll::Ready(Ok(()));
                            }
                            let desc = if n >= 2 { ctrl[1] } else { 0 };
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                format!("peer sent TLS alert description={desc}"),
                            )));
                        }
                        Ok((linux_ffi::TLS_RECORD_TYPE_HANDSHAKE, n)) => {
                            if is_tls13_key_update(&ctrl[..n]) {
                                // Linux kernels < 6.13 reject repeated TLS_RX/TLS_TX rekey
                                // setsockopt calls; close cleanly so peers reconnect rather
                                // than failing subsequent records with EBADMSG.
                                self.read_closed = true;
                                if !self.write_closed {
                                    let _ = linux_ffi::send_close_notify(fd);
                                    self.write_closed = true;
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "peer requested TLS 1.3 KeyUpdate (kTLS rekey unsupported; closing for reconnect)",
                                )));
                            }
                            // Ignore non-rekey post-handshake records (e.g. NewSessionTicket).
                            continue;
                        }
                        Ok((linux_ffi::TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC, _)) => {
                            // Ignore middlebox compatibility ChangeCipherSpec records.
                            continue;
                        }
                        Ok((linux_ffi::TLS_RECORD_TYPE_DATA, n)) => {
                            let take = n.min(buf.remaining());
                            buf.put_slice(&ctrl[..take]);
                            if take < n {
                                self.drained = Some((0, ctrl[take..n].to_vec()));
                            }
                            return Poll::Ready(Ok(()));
                        }
                        Ok((other, _)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected kTLS record type 0x{other:02x}"),
                            )));
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            continue;
                        }
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }
                other => return other,
            }
        }
    }
}

#[cfg(all(target_os = "linux", not(feature = "fips")))]
impl AsyncWrite for KtlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            let _ = linux_ffi::send_close_notify(self.inner.as_raw_fd());
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Server-side TLS stream backed either by Linux kTLS or userspace `tokio-rustls`.
pub enum MaybeKtlsServerStream {
    #[cfg(all(target_os = "linux", not(feature = "fips")))]
    Ktls(KtlsStream),
    Rustls(Box<tokio_rustls::server::TlsStream<CorkStream<TcpStream>>>),
}

impl MaybeKtlsServerStream {
    pub fn is_ktls(&self) -> bool {
        #[cfg(all(target_os = "linux", not(feature = "fips")))]
        {
            matches!(self, Self::Ktls(_))
        }
        #[cfg(not(all(target_os = "linux", not(feature = "fips"))))]
        {
            false
        }
    }

    pub fn tcp_stream(&self) -> &TcpStream {
        match self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => s.get_ref(),
            Self::Rustls(s) => s.get_ref().0.get_ref(),
        }
    }
}

impl AsyncRead for MaybeKtlsServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => Pin::new(s).poll_read(cx, buf),
            Self::Rustls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeKtlsServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => Pin::new(s).poll_write(cx, buf),
            Self::Rustls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => Pin::new(s).poll_flush(cx),
            Self::Rustls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => Pin::new(s).poll_shutdown(cx),
            Self::Rustls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Client-side TLS stream backed either by Linux kTLS or userspace `tokio-rustls`.
pub enum MaybeKtlsClientStream {
    #[cfg(all(target_os = "linux", not(feature = "fips")))]
    Ktls(KtlsStream),
    Rustls(Box<tokio_rustls::client::TlsStream<CorkStream<TcpStream>>>),
}

impl MaybeKtlsClientStream {
    pub fn is_ktls(&self) -> bool {
        #[cfg(all(target_os = "linux", not(feature = "fips")))]
        {
            matches!(self, Self::Ktls(_))
        }
        #[cfg(not(all(target_os = "linux", not(feature = "fips"))))]
        {
            false
        }
    }

    pub fn tcp_stream(&self) -> &TcpStream {
        match self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => s.get_ref(),
            Self::Rustls(s) => s.get_ref().0.get_ref(),
        }
    }
}

impl AsyncRead for MaybeKtlsClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => Pin::new(s).poll_read(cx, buf),
            Self::Rustls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeKtlsClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => Pin::new(s).poll_write(cx, buf),
            Self::Rustls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => Pin::new(s).poll_flush(cx),
            Self::Rustls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(all(target_os = "linux", not(feature = "fips")))]
            Self::Ktls(s) => Pin::new(s).poll_shutdown(cx),
            Self::Rustls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Result of accepting a server-side TLS connection, carrying the optional peer
/// leaf certificate CN (extracted before any kTLS handoff) and the ready stream.
pub struct AcceptedTlsStream {
    pub stream: MaybeKtlsServerStream,
    pub peer_cn: Option<String>,
}

/// Accepts a server-side TLS connection and transparently offloads it to Linux
/// kTLS when enabled, non-FIPS, and supported by the kernel for the negotiated
/// cipher suite.
pub async fn accept_maybe_ktls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    mode: KtlsMode,
    component: KtlsComponent,
) -> io::Result<AcceptedTlsStream> {
    let frame_handshake =
        cfg!(all(target_os = "linux", not(feature = "fips"))) && mode != KtlsMode::Off;
    let mut tls_stream = acceptor
        .accept(CorkStream::with_record_framing(stream, frame_handshake))
        .await?;
    let peer_cn = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|cert| crate::extract_cn_from_der(cert.as_ref()));

    if cfg!(feature = "fips") {
        record_fallback(component, FallbackReason::Fips);
        return Ok(AcceptedTlsStream {
            stream: {
                tls_stream.get_mut().0.record_framed = false;
                MaybeKtlsServerStream::Rustls(Box::new(tls_stream))
            },
            peer_cn,
        });
    }
    if mode == KtlsMode::Off {
        record_fallback(component, FallbackReason::Disabled);
        return Ok(AcceptedTlsStream {
            stream: {
                tls_stream.get_mut().0.record_framed = false;
                MaybeKtlsServerStream::Rustls(Box::new(tls_stream))
            },
            peer_cn,
        });
    }

    #[cfg(all(target_os = "linux", not(feature = "fips")))]
    {
        let caps = KtlsCapabilities::probe();
        if !caps.any_supported() {
            record_fallback(component, FallbackReason::KernelUnsupported);
            return Ok(AcceptedTlsStream {
                stream: {
                    tls_stream.get_mut().0.record_framed = false;
                    MaybeKtlsServerStream::Rustls(Box::new(tls_stream))
                },
                peer_cn,
            });
        }
        let Some(suite) = tls_stream.get_ref().1.negotiated_cipher_suite() else {
            record_fallback(component, FallbackReason::CipherUnsupported);
            return Ok(AcceptedTlsStream {
                stream: {
                    tls_stream.get_mut().0.record_framed = false;
                    MaybeKtlsServerStream::Rustls(Box::new(tls_stream))
                },
                peer_cn,
            });
        };
        if !caps.supports_suite(suite) {
            record_fallback(component, FallbackReason::CipherUnsupported);
            return Ok(AcceptedTlsStream {
                stream: {
                    tls_stream.get_mut().0.record_framed = false;
                    MaybeKtlsServerStream::Rustls(Box::new(tls_stream))
                },
                peer_cn,
            });
        }

        tokio::io::AsyncWriteExt::flush(&mut tls_stream).await?;
        tls_stream.get_mut().0.corked = true;
        let drained = drain_rustls_stream(&mut tls_stream).await?;
        let (cork, conn) = tls_stream.into_inner();
        let tcp = cork.into_inner();

        let secrets = conn.dangerous_extract_secrets().map_err(|e| {
            record_fallback(component, FallbackReason::SetupError);
            io::Error::other(format!("rustls secret extraction failed: {e}"))
        })?;
        let bucket = linux_ffi::configure_socket_ktls(tcp.as_raw_fd(), suite, secrets)
            .inspect_err(|_| {
                record_fallback(component, FallbackReason::SetupError);
            })?;
        record_offloaded(component, bucket);
        Ok(AcceptedTlsStream {
            stream: MaybeKtlsServerStream::Ktls(KtlsStream::new(tcp, drained, component)),
            peer_cn,
        })
    }

    #[cfg(not(all(target_os = "linux", not(feature = "fips"))))]
    {
        record_fallback(component, FallbackReason::KernelUnsupported);
        Ok(AcceptedTlsStream {
            stream: {
                tls_stream.get_mut().0.record_framed = false;
                MaybeKtlsServerStream::Rustls(Box::new(tls_stream))
            },
            peer_cn,
        })
    }
}

/// Connects a client-side TLS session and transparently offloads it to Linux
/// kTLS when enabled, non-FIPS, and supported by the kernel for the negotiated
/// cipher suite.
pub async fn connect_maybe_ktls(
    connector: &TlsConnector,
    server_name: ServerName<'static>,
    stream: TcpStream,
    mode: KtlsMode,
    component: KtlsComponent,
) -> io::Result<MaybeKtlsClientStream> {
    let frame_handshake =
        cfg!(all(target_os = "linux", not(feature = "fips"))) && mode != KtlsMode::Off;
    let mut tls_stream = connector
        .connect(
            server_name,
            CorkStream::with_record_framing(stream, frame_handshake),
        )
        .await?;

    if cfg!(feature = "fips") {
        record_fallback(component, FallbackReason::Fips);
        {
            tls_stream.get_mut().0.record_framed = false;
            return Ok(MaybeKtlsClientStream::Rustls(Box::new(tls_stream)));
        }
    }
    if mode == KtlsMode::Off {
        record_fallback(component, FallbackReason::Disabled);
        {
            tls_stream.get_mut().0.record_framed = false;
            return Ok(MaybeKtlsClientStream::Rustls(Box::new(tls_stream)));
        }
    }

    #[cfg(all(target_os = "linux", not(feature = "fips")))]
    {
        let caps = KtlsCapabilities::probe();
        if !caps.any_supported() {
            record_fallback(component, FallbackReason::KernelUnsupported);
            {
                tls_stream.get_mut().0.record_framed = false;
                return Ok(MaybeKtlsClientStream::Rustls(Box::new(tls_stream)));
            }
        }
        let Some(suite) = tls_stream.get_ref().1.negotiated_cipher_suite() else {
            record_fallback(component, FallbackReason::CipherUnsupported);
            {
                tls_stream.get_mut().0.record_framed = false;
                return Ok(MaybeKtlsClientStream::Rustls(Box::new(tls_stream)));
            }
        };
        if !caps.supports_suite(suite) {
            record_fallback(component, FallbackReason::CipherUnsupported);
            {
                tls_stream.get_mut().0.record_framed = false;
                return Ok(MaybeKtlsClientStream::Rustls(Box::new(tls_stream)));
            }
        }

        tokio::io::AsyncWriteExt::flush(&mut tls_stream).await?;
        tls_stream.get_mut().0.corked = true;
        let drained = drain_rustls_stream(&mut tls_stream).await?;
        let (cork, conn) = tls_stream.into_inner();
        let tcp = cork.into_inner();

        let secrets = conn.dangerous_extract_secrets().map_err(|e| {
            record_fallback(component, FallbackReason::SetupError);
            io::Error::other(format!("rustls secret extraction failed: {e}"))
        })?;
        let bucket = linux_ffi::configure_socket_ktls(tcp.as_raw_fd(), suite, secrets)
            .inspect_err(|_| {
                record_fallback(component, FallbackReason::SetupError);
            })?;
        record_offloaded(component, bucket);
        Ok(MaybeKtlsClientStream::Ktls(KtlsStream::new(
            tcp, drained, component,
        )))
    }

    #[cfg(not(all(target_os = "linux", not(feature = "fips"))))]
    {
        record_fallback(component, FallbackReason::KernelUnsupported);
        Ok(MaybeKtlsClientStream::Rustls(Box::new(tls_stream)))
    }
}

#[cfg(all(target_os = "linux", not(feature = "fips")))]
async fn drain_rustls_stream<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt as _;

    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

/// Returns true if a decrypted TLS 1.3 handshake control record begins with a
/// `KeyUpdate` message (RFC 8446 section 4.6.3, handshake type 24 / 0x18).
#[cfg(any(all(target_os = "linux", not(feature = "fips")), test))]
#[inline]
fn is_tls13_key_update(record: &[u8]) -> bool {
    record.first().copied() == Some(24)
}

#[cfg(all(target_os = "linux", not(feature = "fips")))]
mod linux_ffi {
    use super::{CipherBucket, KtlsCapabilities};
    use rustls::{ConnectionTrafficSecrets, ExtractedSecrets, SupportedCipherSuite};
    use std::io;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::io::{AsRawFd, RawFd};

    const TCP_ULP: libc::c_int = 31;
    const SOL_TLS: libc::c_int = 282;
    const TLS_TX: libc::c_int = 1;
    const TLS_RX: libc::c_int = 2;
    const TLS_SET_RECORD_TYPE: libc::c_int = 1;
    const TLS_GET_RECORD_TYPE: libc::c_int = 2;

    pub(super) const TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC: u8 = 0x14;
    pub(super) const TLS_RECORD_TYPE_ALERT: u8 = 0x15;
    pub(super) const TLS_RECORD_TYPE_HANDSHAKE: u8 = 0x16;
    pub(super) const TLS_RECORD_TYPE_DATA: u8 = 0x17;

    pub(super) const TLS_1_2_VERSION: u16 = 0x0303;
    pub(super) const TLS_1_3_VERSION: u16 = 0x0304;

    pub(super) const TLS_CIPHER_AES_GCM_128: u16 = 51;
    pub(super) const TLS_CIPHER_AES_GCM_256: u16 = 52;
    pub(super) const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct TlsCryptoInfo {
        pub version: u16,
        pub cipher_type: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct Tls12CryptoInfoAesGcm128 {
        pub info: TlsCryptoInfo,
        pub iv: [u8; 8],
        pub key: [u8; 16],
        pub salt: [u8; 4],
        pub rec_seq: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct Tls12CryptoInfoAesGcm256 {
        pub info: TlsCryptoInfo,
        pub iv: [u8; 8],
        pub key: [u8; 32],
        pub salt: [u8; 4],
        pub rec_seq: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct Tls12CryptoInfoChaCha20Poly1305 {
        pub info: TlsCryptoInfo,
        pub iv: [u8; 12],
        pub key: [u8; 32],
        pub rec_seq: [u8; 8],
    }

    enum CryptoInfo {
        AesGcm128(Tls12CryptoInfoAesGcm128),
        AesGcm256(Tls12CryptoInfoAesGcm256),
        ChaCha20Poly1305(Tls12CryptoInfoChaCha20Poly1305),
    }

    impl CryptoInfo {
        fn as_ptr(&self) -> *const libc::c_void {
            match self {
                Self::AesGcm128(v) => (v as *const Tls12CryptoInfoAesGcm128).cast(),
                Self::AesGcm256(v) => (v as *const Tls12CryptoInfoAesGcm256).cast(),
                Self::ChaCha20Poly1305(v) => (v as *const Tls12CryptoInfoChaCha20Poly1305).cast(),
            }
        }

        fn len(&self) -> libc::socklen_t {
            match self {
                Self::AesGcm128(_) => std::mem::size_of::<Tls12CryptoInfoAesGcm128>() as _,
                Self::AesGcm256(_) => std::mem::size_of::<Tls12CryptoInfoAesGcm256>() as _,
                Self::ChaCha20Poly1305(_) => {
                    std::mem::size_of::<Tls12CryptoInfoChaCha20Poly1305>() as _
                }
            }
        }

        fn bucket(&self) -> CipherBucket {
            match self {
                Self::AesGcm128(_) => CipherBucket::Aes128Gcm,
                Self::AesGcm256(_) => CipherBucket::Aes256Gcm,
                Self::ChaCha20Poly1305(_) => CipherBucket::ChaCha20Poly1305,
            }
        }

        fn from_rustls(
            suite: SupportedCipherSuite,
            seq: u64,
            secrets: ConnectionTrafficSecrets,
        ) -> io::Result<Self> {
            let version = match suite {
                SupportedCipherSuite::Tls12(_) => TLS_1_2_VERSION,
                SupportedCipherSuite::Tls13(_) => TLS_1_3_VERSION,
            };
            match secrets {
                ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                    let iv_bytes = iv.as_ref();
                    let key_bytes = key.as_ref();
                    if iv_bytes.len() != 12 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "unexpected AES-GCM IV length",
                        ));
                    }
                    let mut salt = [0u8; 4];
                    let mut explicit_iv = [0u8; 8];
                    salt.copy_from_slice(&iv_bytes[..4]);
                    explicit_iv.copy_from_slice(&iv_bytes[4..12]);
                    match key_bytes.len() {
                        16 => {
                            let mut k = [0u8; 16];
                            k.copy_from_slice(key_bytes);
                            Ok(Self::AesGcm128(Tls12CryptoInfoAesGcm128 {
                                info: TlsCryptoInfo {
                                    version,
                                    cipher_type: TLS_CIPHER_AES_GCM_128,
                                },
                                iv: explicit_iv,
                                key: k,
                                salt,
                                rec_seq: seq.to_be_bytes(),
                            }))
                        }
                        32 => {
                            // rustls 0.22+ may emit 32-byte key in Aes128Gcm for TLS 1.2 AES-256-GCM
                            let mut k = [0u8; 32];
                            k.copy_from_slice(key_bytes);
                            Ok(Self::AesGcm256(Tls12CryptoInfoAesGcm256 {
                                info: TlsCryptoInfo {
                                    version,
                                    cipher_type: TLS_CIPHER_AES_GCM_256,
                                },
                                iv: explicit_iv,
                                key: k,
                                salt,
                                rec_seq: seq.to_be_bytes(),
                            }))
                        }
                        _ => Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "unexpected AES-GCM key length",
                        )),
                    }
                }
                ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                    let iv_bytes = iv.as_ref();
                    let key_bytes = key.as_ref();
                    if iv_bytes.len() != 12 || key_bytes.len() != 32 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "unexpected AES-256-GCM secret lengths",
                        ));
                    }
                    let mut salt = [0u8; 4];
                    let mut explicit_iv = [0u8; 8];
                    let mut k = [0u8; 32];
                    salt.copy_from_slice(&iv_bytes[..4]);
                    explicit_iv.copy_from_slice(&iv_bytes[4..12]);
                    k.copy_from_slice(key_bytes);
                    Ok(Self::AesGcm256(Tls12CryptoInfoAesGcm256 {
                        info: TlsCryptoInfo {
                            version,
                            cipher_type: TLS_CIPHER_AES_GCM_256,
                        },
                        iv: explicit_iv,
                        key: k,
                        salt,
                        rec_seq: seq.to_be_bytes(),
                    }))
                }
                ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                    let iv_bytes = iv.as_ref();
                    let key_bytes = key.as_ref();
                    if iv_bytes.len() != 12 || key_bytes.len() != 32 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "unexpected ChaCha20-Poly1305 secret lengths",
                        ));
                    }
                    let mut iv_arr = [0u8; 12];
                    let mut k = [0u8; 32];
                    iv_arr.copy_from_slice(iv_bytes);
                    k.copy_from_slice(key_bytes);
                    Ok(Self::ChaCha20Poly1305(Tls12CryptoInfoChaCha20Poly1305 {
                        info: TlsCryptoInfo {
                            version,
                            cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                        },
                        iv: iv_arr,
                        key: k,
                        rec_seq: seq.to_be_bytes(),
                    }))
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "cipher suite not supported by Linux kTLS",
                )),
            }
        }
    }

    fn set_tcp_ulp_tls(fd: RawFd) -> io::Result<()> {
        let ret =
            unsafe { libc::setsockopt(fd, libc::IPPROTO_TCP, TCP_ULP, c"tls".as_ptr().cast(), 4) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_tls_crypto_info(fd: RawFd, dir: libc::c_int, info: &CryptoInfo) -> io::Result<()> {
        let ret = unsafe { libc::setsockopt(fd, SOL_TLS, dir, info.as_ptr(), info.len()) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn configure_socket_ktls(
        fd: RawFd,
        suite: SupportedCipherSuite,
        secrets: ExtractedSecrets,
    ) -> io::Result<CipherBucket> {
        let (tx_seq, tx_sec) = secrets.tx;
        let (rx_seq, rx_sec) = secrets.rx;
        let tx_info = CryptoInfo::from_rustls(suite, tx_seq, tx_sec)?;
        let rx_info = CryptoInfo::from_rustls(suite, rx_seq, rx_sec)?;
        let bucket = tx_info.bucket();

        set_tcp_ulp_tls(fd)?;
        set_tls_crypto_info(fd, TLS_TX, &tx_info)?;
        set_tls_crypto_info(fd, TLS_RX, &rx_info)?;
        Ok(bucket)
    }

    fn probe_single_cipher(
        listener: &TcpListener,
        addr: std::net::SocketAddr,
        info: &CryptoInfo,
    ) -> (bool, bool) {
        let Ok(client) = TcpStream::connect(addr) else {
            return (false, false);
        };
        let Ok((_server, _)) = listener.accept() else {
            return (false, false);
        };
        let fd = client.as_raw_fd();
        if set_tcp_ulp_tls(fd).is_err() {
            return (false, false);
        }
        let ok = set_tls_crypto_info(fd, TLS_TX, info).is_ok()
            && set_tls_crypto_info(fd, TLS_RX, info).is_ok();
        (true, ok)
    }

    pub(super) fn probe_kernel_ktls() -> KtlsCapabilities {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return KtlsCapabilities::default();
        };
        let Ok(addr) = listener.local_addr() else {
            return KtlsCapabilities::default();
        };

        let make_aes128 = |version| {
            CryptoInfo::AesGcm128(Tls12CryptoInfoAesGcm128 {
                info: TlsCryptoInfo {
                    version,
                    cipher_type: TLS_CIPHER_AES_GCM_128,
                },
                iv: [0; 8],
                key: [0; 16],
                salt: [0; 4],
                rec_seq: [0; 8],
            })
        };
        let make_aes256 = |version| {
            CryptoInfo::AesGcm256(Tls12CryptoInfoAesGcm256 {
                info: TlsCryptoInfo {
                    version,
                    cipher_type: TLS_CIPHER_AES_GCM_256,
                },
                iv: [0; 8],
                key: [0; 32],
                salt: [0; 4],
                rec_seq: [0; 8],
            })
        };
        let make_chacha = |version| {
            CryptoInfo::ChaCha20Poly1305(Tls12CryptoInfoChaCha20Poly1305 {
                info: TlsCryptoInfo {
                    version,
                    cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                },
                iv: [0; 12],
                key: [0; 32],
                rec_seq: [0; 8],
            })
        };

        let (ulp, tls13_aes_128_gcm) =
            probe_single_cipher(&listener, addr, &make_aes128(TLS_1_3_VERSION));
        if !ulp {
            return KtlsCapabilities::default();
        }
        let (_, tls13_aes_256_gcm) =
            probe_single_cipher(&listener, addr, &make_aes256(TLS_1_3_VERSION));
        let (_, tls13_chacha20_poly1305) =
            probe_single_cipher(&listener, addr, &make_chacha(TLS_1_3_VERSION));
        let (_, tls12_aes_128_gcm) =
            probe_single_cipher(&listener, addr, &make_aes128(TLS_1_2_VERSION));
        let (_, tls12_aes_256_gcm) =
            probe_single_cipher(&listener, addr, &make_aes256(TLS_1_2_VERSION));
        let (_, tls12_chacha20_poly1305) =
            probe_single_cipher(&listener, addr, &make_chacha(TLS_1_2_VERSION));

        KtlsCapabilities {
            linux_ulp_available: true,
            fips_blocked: false,
            tls13_aes_128_gcm,
            tls13_aes_256_gcm,
            tls13_chacha20_poly1305,
            tls12_aes_128_gcm,
            tls12_aes_256_gcm,
            tls12_chacha20_poly1305,
        }
    }

    pub(super) fn recv_tls_record(fd: RawFd, buf: &mut [u8]) -> io::Result<(u8, usize)> {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u64; 8];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;

        let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut record_type = TLS_RECORD_TYPE_DATA;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == SOL_TLS && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE {
                    record_type = *libc::CMSG_DATA(cmsg);
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        Ok((record_type, n as usize))
    }

    pub(super) fn send_close_notify(fd: RawFd) -> io::Result<()> {
        let mut alert = [1u8, 0u8]; // AlertLevel::Warning, AlertDescription::CloseNotify
        let mut iov = libc::iovec {
            iov_base: alert.as_mut_ptr().cast(),
            iov_len: alert.len(),
        };
        let mut cmsg_buf = [0u64; 8];
        let cmsg_space = unsafe { libc::CMSG_SPACE(1) as usize };
        let cmsg_len = unsafe { libc::CMSG_LEN(1) };

        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
            }
            (*cmsg).cmsg_level = SOL_TLS;
            (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
            (*cmsg).cmsg_len = cmsg_len as _;
            *libc::CMSG_DATA(cmsg) = TLS_RECORD_TYPE_ALERT;
        }

        let ret = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn ktls_mode_parse_and_display() {
        assert_eq!("off".parse::<KtlsMode>().unwrap(), KtlsMode::Off);
        assert_eq!("auto".parse::<KtlsMode>().unwrap(), KtlsMode::Auto);
        assert_eq!("on".parse::<KtlsMode>().unwrap(), KtlsMode::On);
        assert_eq!(KtlsMode::Off.to_string(), "off");
        assert_eq!(KtlsMode::Auto.to_string(), "auto");
        assert_eq!(KtlsMode::On.to_string(), "on");
        assert!("bogus".parse::<KtlsMode>().is_err());
    }

    #[test]
    fn ktls_validate_startup_respects_capabilities_and_fips() {
        let none = KtlsCapabilities::default();
        assert_eq!(KtlsMode::Off.validate_startup(none).unwrap(), KtlsMode::Off);
        assert_eq!(
            KtlsMode::Auto.validate_startup(none).unwrap(),
            KtlsMode::Off
        );
        assert!(KtlsMode::On.validate_startup(none).is_err());

        let full = KtlsCapabilities {
            linux_ulp_available: true,
            fips_blocked: false,
            tls13_aes_128_gcm: true,
            tls13_aes_256_gcm: true,
            tls13_chacha20_poly1305: true,
            tls12_aes_128_gcm: true,
            tls12_aes_256_gcm: true,
            tls12_chacha20_poly1305: true,
        };
        if cfg!(feature = "fips") {
            assert_eq!(
                KtlsMode::Auto.validate_startup(full).unwrap(),
                KtlsMode::Off
            );
            assert!(KtlsMode::On.validate_startup(full).is_err());
        } else {
            assert_eq!(
                KtlsMode::Auto.validate_startup(full).unwrap(),
                KtlsMode::Auto
            );
            assert_eq!(KtlsMode::On.validate_startup(full).unwrap(), KtlsMode::On);
        }
    }

    #[cfg(all(target_os = "linux", not(feature = "fips")))]
    #[test]
    fn linux_crypto_info_struct_layouts_match_uapi() {
        assert_eq!(std::mem::size_of::<linux_ffi::TlsCryptoInfo>(), 4);
        assert_eq!(
            std::mem::size_of::<linux_ffi::Tls12CryptoInfoAesGcm128>(),
            40
        );
        assert_eq!(
            std::mem::size_of::<linux_ffi::Tls12CryptoInfoAesGcm256>(),
            56
        );
        assert_eq!(
            std::mem::size_of::<linux_ffi::Tls12CryptoInfoChaCha20Poly1305>(),
            56
        );
    }

    #[test]
    fn probe_and_prometheus_metrics_render() {
        let caps = KtlsCapabilities::probe();
        if cfg!(feature = "fips") {
            assert!(caps.fips_blocked);
            assert!(!caps.any_supported());
        }
        let prom = render_prometheus_metrics();
        assert!(prom.contains("tachyk_ktls_available "));
        assert!(prom.contains("tachyk_ktls_fips_blocked "));
        assert!(prom.contains("tachyk_ktls_offloaded_connections_total{component=\"api\""));
        assert!(prom.contains("tachyk_ktls_fallback_connections_total{component=\"k8s_api\""));
        assert!(prom.contains("tachyk_ktls_active_connections{component=\"raft_server\""));
    }

    #[tokio::test]
    async fn accept_and_connect_maybe_ktls_roundtrip_and_fallback() {
        let dir = tempfile::tempdir().unwrap();
        crate::init_cluster_certs(dir.path()).unwrap();
        let srv_cfg = crate::build_server_tls_config(
            &dir.path().join("server.crt"),
            &dir.path().join("server.key"),
            &dir.path().join("ca.crt"),
        )
        .unwrap();
        let cli_cfg = crate::build_client_tls_config(
            &dir.path().join("ca.crt"),
            &dir.path().join("admin.crt"),
            &dir.path().join("admin.key"),
        )
        .unwrap();

        for mode in [KtlsMode::Off, KtlsMode::Auto] {
            let srv_prep = prepare_server_config_for_ktls(&srv_cfg, mode);
            let cli_prep = prepare_client_config_for_ktls(&cli_cfg, mode);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = TlsAcceptor::from(srv_prep);
            let connector = TlsConnector::from(cli_prep);

            let srv_task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut accepted = accept_maybe_ktls(&acceptor, tcp, mode, KtlsComponent::Api)
                    .await
                    .unwrap();
                assert!(accepted.peer_cn.is_some());
                let mut buf = [0u8; 32];
                let n = accepted.stream.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"ping-ktls-payload");
                accepted
                    .stream
                    .write_all(b"pong-ktls-payload")
                    .await
                    .unwrap();
                accepted.stream.shutdown().await.unwrap();
                accepted.stream.is_ktls()
            });

            let tcp = TcpStream::connect(addr).await.unwrap();
            let server_name = ServerName::try_from("localhost").unwrap().to_owned();
            let mut client = connect_maybe_ktls(
                &connector,
                server_name,
                tcp,
                mode,
                KtlsComponent::RaftClient,
            )
            .await
            .unwrap();
            client.write_all(b"ping-ktls-payload").await.unwrap();
            client.flush().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong-ktls-payload");
            client.shutdown().await.unwrap();

            let srv_was_ktls = srv_task.await.unwrap();
            let caps = KtlsCapabilities::probe();
            if mode == KtlsMode::Off || !caps.any_supported() || cfg!(feature = "fips") {
                assert!(!srv_was_ktls);
                assert!(!client.is_ktls());
            } else {
                assert!(srv_was_ktls);
                assert!(client.is_ktls());
            }
        }
    }
    #[test]
    fn detects_tls13_key_update_handshake_type() {
        assert!(is_tls13_key_update(&[24, 0, 0, 1, 0]));
        assert!(is_tls13_key_update(&[24, 0, 0, 1, 1]));
        assert!(!is_tls13_key_update(&[4, 0, 0, 16])); // NewSessionTicket
        assert!(!is_tls13_key_update(&[]));
    }

    #[tokio::test]
    async fn ktls_interop_with_non_ktls_peer_and_large_transfer() {
        let dir = tempfile::tempdir().unwrap();
        crate::init_cluster_certs(dir.path()).unwrap();
        let srv_cfg = crate::build_server_tls_config(
            &dir.path().join("server.crt"),
            &dir.path().join("server.key"),
            &dir.path().join("ca.crt"),
        )
        .unwrap();
        let cli_cfg = crate::build_client_tls_config(
            &dir.path().join("ca.crt"),
            &dir.path().join("admin.crt"),
            &dir.path().join("admin.key"),
        )
        .unwrap();

        // 4 MiB deterministic payload spanning >256 TLS records.
        let payload: Vec<u8> = (0..(4 * 1024 * 1024))
            .map(|i: usize| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
            .collect();

        for (srv_mode, cli_mode) in [
            (KtlsMode::Auto, KtlsMode::Off),
            (KtlsMode::Off, KtlsMode::Auto),
            (KtlsMode::Auto, KtlsMode::Auto),
        ] {
            let srv_prep = prepare_server_config_for_ktls(&srv_cfg, srv_mode);
            let cli_prep = prepare_client_config_for_ktls(&cli_cfg, cli_mode);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = TlsAcceptor::from(srv_prep);
            let connector = TlsConnector::from(cli_prep);

            let expected = payload.clone();
            let srv_task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut accepted = accept_maybe_ktls(&acceptor, tcp, srv_mode, KtlsComponent::Api)
                    .await
                    .unwrap();
                let mut recv = vec![0u8; expected.len()];
                accepted.stream.read_exact(&mut recv).await.unwrap();
                assert_eq!(recv, expected);
                accepted.stream.write_all(&recv).await.unwrap();
                accepted.stream.shutdown().await.unwrap();
            });

            let tcp = TcpStream::connect(addr).await.unwrap();
            let server_name = ServerName::try_from("localhost").unwrap().to_owned();
            let mut client =
                connect_maybe_ktls(&connector, server_name, tcp, cli_mode, KtlsComponent::Api)
                    .await
                    .unwrap();
            client.write_all(&payload).await.unwrap();
            client.flush().await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
            client.shutdown().await.unwrap();
            srv_task.await.unwrap();
        }
    }
}
