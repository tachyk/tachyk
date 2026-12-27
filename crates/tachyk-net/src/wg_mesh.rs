//! Optional node-to-node WireGuard auto-mesh: local X25519 keypair management,
//! control-plane peer registry and discovery, endpoint rotation, optional UDP
//! NAT relay fallback, and Prometheus metrics.
//!
//! Scope: node-to-node cluster mesh connectivity only. Off by default unless
//! explicitly enabled via `--wg-auto-mesh`. Private keys are generated locally
//! with `0600` permissions and never leave the node.

use crate::overlay::{
    OverlayCommand, OverlayConfig, OverlayError, OverlayPlan, WG_PUBKEY_ANNOTATION,
    WIREGUARD_DEVICE,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tachyk_store::Store;
use thiserror::Error;
use tokio::net::UdpSocket;

/// MVCC store prefix holding registered WireGuard auto-mesh peers.
pub const WG_MESH_PEERS_PREFIX: &[u8] = b"wg-mesh/v1/peers/";
/// Default UDP port for the optional control-plane WireGuard NAT relay fallback.
pub const DEFAULT_WG_RELAY_PORT: u16 = 51821;
/// Wire magic prefix for control-plane relayed WireGuard UDP frames.
pub const WG_RELAY_MAGIC: [u8; 4] = *b"TKWG";
/// Header size of a relayed UDP frame: 4-byte magic + 8-byte src ID + 8-byte dst ID.
pub const WG_RELAY_HEADER_LEN: usize = 20;
/// Maximum UDP payload size accepted by the relay.
pub const WG_RELAY_MAX_PACKET: usize = 65_507;

/// Errors returned by WireGuard auto-mesh operations.
#[derive(Debug, Error)]
pub enum WgMeshError {
    #[error("invalid WireGuard mesh configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid WireGuard key: {0}")]
    InvalidKey(String),
    #[error("peer not found: {0}")]
    PeerNotFound(String),
    #[error("unauthorized endpoint update for peer '{0}': public key mismatch")]
    PublicKeyMismatch(String),
    #[error("invalid relay frame: {0}")]
    InvalidRelayFrame(String),
    #[error("store error: {0}")]
    Store(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

// ---------------------------------------------------------------------------
// RFC 7748 X25519 keypair generation & local 0600 key storage
// ---------------------------------------------------------------------------

/// A local WireGuard X25519 keypair.
///
/// The private key is zeroized on drop and must never be transmitted off the node.
pub struct WgKeyPair {
    private_key: [u8; 32],
    public_key: [u8; 32],
}

impl std::fmt::Debug for WgKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgKeyPair")
            .field("public_key", &self.public_key_base64())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl Drop for WgKeyPair {
    fn drop(&mut self) {
        for byte in &mut self.private_key {
            // SAFETY: `byte` is a valid, aligned mutable reference inside `self`.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

impl WgKeyPair {
    /// Generates a fresh X25519 WireGuard keypair using the system CSPRNG.
    pub fn generate() -> Result<Self, WgMeshError> {
        let rng = SystemRandom::new();
        let mut secret = [0u8; 32];
        rng.fill(&mut secret)
            .map_err(|_| WgMeshError::Crypto("system CSPRNG failed".into()))?;
        Ok(Self::from_private_bytes(secret))
    }

    /// Constructs a keypair from raw 32-byte X25519 private key material,
    /// clamping per RFC 7748 and deriving the corresponding public key.
    pub fn from_private_bytes(mut secret: [u8; 32]) -> Self {
        secret[0] &= 248;
        secret[31] &= 127;
        secret[31] |= 64;
        let public_key = x25519_basepoint(&secret);
        Self {
            private_key: secret,
            public_key,
        }
    }

    /// Parses a standard WireGuard base64-encoded private key and derives its public key.
    pub fn from_private_base64(encoded: &str) -> Result<Self, WgMeshError> {
        let bytes = decode_wg_key_bytes(encoded)?;
        Ok(Self::from_private_bytes(bytes))
    }

    /// Returns the raw 32-byte public key.
    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Returns the standard 44-character base64-encoded WireGuard public key.
    pub fn public_key_base64(&self) -> String {
        B64.encode(self.public_key)
    }

    /// Returns the standard 44-character base64-encoded WireGuard private key.
    pub fn private_key_base64(&self) -> String {
        B64.encode(self.private_key)
    }

    /// Returns the 8-byte relay peer identifier derived from `SHA-256(public_key)`.
    pub fn peer_id(&self) -> [u8; 8] {
        peer_id_from_pubkey_bytes(&self.public_key)
    }
}

/// Validates and decodes a 44-character standard base64 WireGuard key into 32 bytes.
pub fn validate_wg_public_key(key: &str) -> Result<[u8; 32], WgMeshError> {
    let bytes = decode_wg_key_bytes(key)?;
    if bytes.iter().all(|&b| b == 0) {
        return Err(WgMeshError::InvalidKey(
            "all-zero key is not allowed".into(),
        ));
    }
    Ok(bytes)
}

fn decode_wg_key_bytes(encoded: &str) -> Result<[u8; 32], WgMeshError> {
    let trimmed = encoded.trim();
    if trimmed.len() != 44 || !trimmed.ends_with('=') {
        return Err(WgMeshError::InvalidKey(
            "expected 44-character base64 WireGuard key".into(),
        ));
    }
    let decoded = B64
        .decode(trimmed.as_bytes())
        .map_err(|e| WgMeshError::InvalidKey(format!("base64 decode failed: {e}")))?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| WgMeshError::InvalidKey("decoded key must be exactly 32 bytes".into()))?;
    Ok(arr)
}

/// Derives the 8-byte relay peer identifier from a raw 32-byte public key.
pub fn peer_id_from_pubkey_bytes(pubkey: &[u8; 32]) -> [u8; 8] {
    let digest = Sha256::digest(pubkey);
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest[..8]);
    id
}

/// Derives the 8-byte relay peer identifier from a base64 WireGuard public key.
pub fn peer_id_from_pubkey(pubkey_b64: &str) -> Result<[u8; 8], WgMeshError> {
    let bytes = validate_wg_public_key(pubkey_b64)?;
    Ok(peer_id_from_pubkey_bytes(&bytes))
}

/// Loads an existing WireGuard private key from `path`, or generates a new local
/// keypair and writes it atomically with `0600` permissions.
pub fn ensure_local_keypair(path: &Path) -> Result<WgKeyPair, WgMeshError> {
    if path.exists() {
        let contents = std::fs::read_to_string(path)?;
        let kp = WgKeyPair::from_private_base64(&contents)?;
        enforce_key_file_mode(path)?;
        return Ok(kp);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let kp = WgKeyPair::generate()?;
    let tmp_path = path.with_extension(format!("key.tmp.{}", std::process::id()));
    write_secret_file_0600(
        &tmp_path,
        format!("{}\n", kp.private_key_base64()).as_bytes(),
    )?;
    std::fs::rename(&tmp_path, path)?;
    enforce_key_file_mode(path)?;
    Ok(kp)
}

fn write_secret_file_0600(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

fn enforce_key_file_mode(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

// Constant-time RFC 7748 X25519 scalar multiplication over GF(2^255 - 19).
// Uses 5x51-bit limbs so all intermediate additions/multiplications stay in u64/u128.

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Self {
        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes([
                b[off],
                b[off + 1],
                b[off + 2],
                b[off + 3],
                b[off + 4],
                b[off + 5],
                b[off + 6],
                b[off + 7],
            ])
        };
        let l0 = load8(0) & MASK51;
        let l1 = (load8(6) >> 3) & MASK51;
        let l2 = (load8(12) >> 6) & MASK51;
        let l3 = (load8(19) >> 1) & MASK51;
        let l4 = (load8(24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.0;
        let mut c: u64;
        for _ in 0..2 {
            c = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c;
            c = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c;
            c = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c;
            c = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c;
            c = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c * 19;
        }

        // Compute q = floor((h + 19) / 2^255) to subtract p if h >= p.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let mut write_u64 = |off: usize, v: u64| {
            let le = v.to_le_bytes();
            for i in 0..8 {
                if off + i < 32 {
                    out[off + i] |= le[i];
                }
            }
        };
        write_u64(0, h[0]);
        write_u64(6, h[1] << 3);
        write_u64(12, h[2] << 6);
        write_u64(19, h[3] << 1);
        write_u64(24, h[4] << 12);
        out
    }

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(self, rhs: Self) -> Self {
        // Add 2*p to prevent underflow.
        const P0: u64 = 0x000F_FFFF_FFFF_FFDA;
        const P14: u64 = 0x000F_FFFF_FFFF_FFFE;
        Self([
            (self.0[0] + P0) - rhs.0[0],
            (self.0[1] + P14) - rhs.0[1],
            (self.0[2] + P14) - rhs.0[2],
            (self.0[3] + P14) - rhs.0[3],
            (self.0[4] + P14) - rhs.0[4],
        ])
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;

        let a0 = a[0] as u128;
        let a1 = a[1] as u128;
        let a2 = a[2] as u128;
        let a3 = a[3] as u128;
        let a4 = a[4] as u128;

        let mut t0 = a0 * (b[0] as u128) + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 =
            a0 * (b[1] as u128) + a1 * (b[0] as u128) + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * (b[2] as u128)
            + a1 * (b[1] as u128)
            + a2 * (b[0] as u128)
            + a3 * b4_19
            + a4 * b3_19;
        let mut t3 = a0 * (b[3] as u128)
            + a1 * (b[2] as u128)
            + a2 * (b[1] as u128)
            + a3 * (b[0] as u128)
            + a4 * b4_19;
        let mut t4 = a0 * (b[4] as u128)
            + a1 * (b[3] as u128)
            + a2 * (b[2] as u128)
            + a3 * (b[1] as u128)
            + a4 * (b[0] as u128);

        let mut c = t0 >> 51;
        t0 &= MASK51 as u128;
        t1 += c;
        c = t1 >> 51;
        t1 &= MASK51 as u128;
        t2 += c;
        c = t2 >> 51;
        t2 &= MASK51 as u128;
        t3 += c;
        c = t3 >> 51;
        t3 &= MASK51 as u128;
        t4 += c;
        c = t4 >> 51;
        t4 &= MASK51 as u128;
        t0 += c * 19;
        c = t0 >> 51;
        t0 &= MASK51 as u128;
        t1 += c;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn mul_a24(self) -> Self {
        const A24: u128 = 121_665;
        let mut t0 = (self.0[0] as u128) * A24;
        let mut t1 = (self.0[1] as u128) * A24;
        let mut t2 = (self.0[2] as u128) * A24;
        let mut t3 = (self.0[3] as u128) * A24;
        let mut t4 = (self.0[4] as u128) * A24;

        let mut c = t0 >> 51;
        t0 &= MASK51 as u128;
        t1 += c;
        c = t1 >> 51;
        t1 &= MASK51 as u128;
        t2 += c;
        c = t2 >> 51;
        t2 &= MASK51 as u128;
        t3 += c;
        c = t3 >> 51;
        t3 &= MASK51 as u128;
        t4 += c;
        c = t4 >> 51;
        t4 &= MASK51 as u128;
        t0 += c * 19;
        c = t0 >> 51;
        t0 &= MASK51 as u128;
        t1 += c;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    fn invert(self) -> Self {
        // Compute self^(p - 2) where p - 2 = 2^255 - 21.
        let z2 = self.sq();
        let z9 = z2.sq().sq().mul(self);
        let z11 = z9.mul(z2);
        let t0 = z11.sq().mul(z9);
        let mut t1 = t0.sq();
        for _ in 1..5 {
            t1 = t1.sq();
        }
        let z10_0 = t1.mul(t0);
        let mut t2 = z10_0.sq();
        for _ in 1..10 {
            t2 = t2.sq();
        }
        let z20_0 = t2.mul(z10_0);
        let mut t3 = z20_0.sq();
        for _ in 1..20 {
            t3 = t3.sq();
        }
        let z40_0 = t3.mul(z20_0);
        let mut t4 = z40_0.sq();
        for _ in 1..10 {
            t4 = t4.sq();
        }
        let z50_0 = t4.mul(z10_0);
        let mut t5 = z50_0.sq();
        for _ in 1..50 {
            t5 = t5.sq();
        }
        let z100_0 = t5.mul(z50_0);
        let mut t6 = z100_0.sq();
        for _ in 1..100 {
            t6 = t6.sq();
        }
        let z200_0 = t6.mul(z100_0);
        let mut t7 = z200_0.sq();
        for _ in 1..50 {
            t7 = t7.sq();
        }
        let z250_0 = t7.mul(z50_0);
        let mut t8 = z250_0.sq();
        for _ in 1..5 {
            t8 = t8.sq();
        }
        t8.mul(z11)
    }

    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(swap & 1);
        for i in 0..5 {
            let x = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= x;
            b.0[i] ^= x;
        }
    }
}

/// Computes RFC 7748 X25519 scalar multiplication `X25519(k, u)`.
pub fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let mut u = *u_bytes;
    u[31] &= 127;

    let x_1 = Fe::from_bytes(&u);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));
    }

    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);

    x_2.mul(z_2.invert()).to_bytes()
}

fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ---------------------------------------------------------------------------
// Control-plane peer registry, discovery & endpoint rotation
// ---------------------------------------------------------------------------

/// A node registered in the control-plane WireGuard auto-mesh peer registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerRecord {
    pub node_name: String,
    /// Standard 44-character base64 WireGuard public key.
    pub public_key: String,
    /// Advertised direct UDP WireGuard endpoint (`<ip>:<port>`).
    pub endpoint: SocketAddr,
    /// Canonical IPv4 pod CIDR owned by this node.
    pub pod_cidr: String,
    /// True when the node reports being behind NAT and requests relay fallback.
    #[serde(default)]
    pub nat_behind: bool,
    /// Optional control-plane UDP relay endpoint assigned for NAT fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_endpoint: Option<SocketAddr>,
    /// Monotonic peer revision incremented on registration or update.
    #[serde(default)]
    pub revision: u64,
    /// Unix timestamp (seconds) of the last registration or endpoint update.
    #[serde(default)]
    pub updated_at_unix: u64,
}

/// Request sent by a joining node to register its WireGuard public key and endpoint.
/// Never carries a private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerRegistration {
    pub node_name: String,
    pub public_key: String,
    pub endpoint: SocketAddr,
    pub pod_cidr: String,
    #[serde(default)]
    pub nat_behind: bool,
}

/// Request sent by an existing node when its underlay or public IP/port changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgEndpointUpdate {
    pub node_name: String,
    /// Must match the peer's currently registered public key.
    pub public_key: String,
    pub endpoint: SocketAddr,
    #[serde(default)]
    pub nat_behind: Option<bool>,
}

/// Peer set snapshot returned by the control plane during join, discovery, or endpoint updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerSetResponse {
    pub cluster_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_endpoint: Option<SocketAddr>,
    pub peers: Vec<WgPeerRecord>,
}

/// Store key for a peer record: `wg-mesh/v1/peers/<node_name>`.
pub fn wg_mesh_peer_key(node_name: &str) -> Vec<u8> {
    format!("wg-mesh/v1/peers/{node_name}").into_bytes()
}

/// Immutable point-in-time snapshot of WireGuard auto-mesh counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WgMeshMetricsSnapshot {
    pub key_exchanges_total: u64,
    pub endpoint_updates_total: u64,
    pub relay_packets_total: u64,
    pub relay_bytes_total: u64,
    pub relay_dropped_packets_total: u64,
}

/// Lock-free atomic Prometheus counters for WireGuard auto-mesh and UDP relay.
#[derive(Debug, Default)]
pub struct WgMeshMetrics {
    pub key_exchanges_total: AtomicU64,
    pub endpoint_updates_total: AtomicU64,
    pub relay_packets_total: AtomicU64,
    pub relay_bytes_total: AtomicU64,
    pub relay_dropped_packets_total: AtomicU64,
}

impl WgMeshMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn snapshot(&self) -> WgMeshMetricsSnapshot {
        WgMeshMetricsSnapshot {
            key_exchanges_total: self.key_exchanges_total.load(Ordering::Relaxed),
            endpoint_updates_total: self.endpoint_updates_total.load(Ordering::Relaxed),
            relay_packets_total: self.relay_packets_total.load(Ordering::Relaxed),
            relay_bytes_total: self.relay_bytes_total.load(Ordering::Relaxed),
            relay_dropped_packets_total: self.relay_dropped_packets_total.load(Ordering::Relaxed),
        }
    }

    /// Renders Prometheus text exposition metrics for WireGuard auto-mesh.
    pub fn render_prometheus(&self, enabled: bool, peer_count: usize) -> String {
        let s = self.snapshot();
        let mut out = String::with_capacity(512);
        out.push_str("# HELP tachyk_wg_mesh_enabled Whether optional WireGuard auto-mesh is enabled (1=enabled, 0=disabled).\n");
        out.push_str("# TYPE tachyk_wg_mesh_enabled gauge\n");
        let _ = writeln!(out, "tachyk_wg_mesh_enabled {}", u8::from(enabled));
        out.push_str(
            "# HELP tachyk_wg_mesh_peers Currently registered WireGuard auto-mesh peers.\n",
        );
        out.push_str("# TYPE tachyk_wg_mesh_peers gauge\n");
        let _ = writeln!(out, "tachyk_wg_mesh_peers {peer_count}");
        out.push_str("# HELP tachyk_wg_mesh_key_exchanges_total Total WireGuard auto-mesh peer key registrations and rotations.\n");
        out.push_str("# TYPE tachyk_wg_mesh_key_exchanges_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_wg_mesh_key_exchanges_total {}",
            s.key_exchanges_total
        );
        out.push_str("# HELP tachyk_wg_mesh_endpoint_updates_total Total WireGuard auto-mesh peer endpoint updates.\n");
        out.push_str("# TYPE tachyk_wg_mesh_endpoint_updates_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_wg_mesh_endpoint_updates_total {}",
            s.endpoint_updates_total
        );
        out.push_str("# HELP tachyk_wg_mesh_relay_packets_total Total UDP packets forwarded by the control-plane WireGuard NAT relay.\n");
        out.push_str("# TYPE tachyk_wg_mesh_relay_packets_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_wg_mesh_relay_packets_total {}",
            s.relay_packets_total
        );
        out.push_str("# HELP tachyk_wg_mesh_relay_bytes_total Total UDP payload bytes forwarded by the control-plane WireGuard NAT relay.\n");
        out.push_str("# TYPE tachyk_wg_mesh_relay_bytes_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_wg_mesh_relay_bytes_total {}",
            s.relay_bytes_total
        );
        out.push_str("# HELP tachyk_wg_mesh_relay_dropped_packets_total Total unauthorized or malformed packets dropped by the WireGuard NAT relay.\n");
        out.push_str("# TYPE tachyk_wg_mesh_relay_dropped_packets_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_wg_mesh_relay_dropped_packets_total {}",
            s.relay_dropped_packets_total
        );
        out
    }
}

/// Control-plane WireGuard auto-mesh peer registry backed by `tachyk-store::Store`.
pub struct WgMeshRegistry {
    relay_endpoint: Option<SocketAddr>,
    metrics: Arc<WgMeshMetrics>,
    revision: AtomicU64,
    /// Authorized peer IDs -> advertised direct endpoint, used by `WgUdpRelay`.
    authorized_peers: RwLock<HashMap<[u8; 8], SocketAddr>>,
}

impl WgMeshRegistry {
    pub fn new(relay_endpoint: Option<SocketAddr>) -> Arc<Self> {
        Arc::new(Self {
            relay_endpoint,
            metrics: WgMeshMetrics::new(),
            revision: AtomicU64::new(0),
            authorized_peers: RwLock::new(HashMap::new()),
        })
    }

    pub fn relay_endpoint(&self) -> Option<SocketAddr> {
        self.relay_endpoint
    }

    pub fn metrics(&self) -> &Arc<WgMeshMetrics> {
        &self.metrics
    }

    /// Registers or rotates a node's WireGuard public key, endpoint, and pod CIDR.
    pub fn register_peer(
        &self,
        store: &Store,
        req: WgPeerRegistration,
    ) -> Result<WgPeerSetResponse, WgMeshError> {
        validate_node_name(&req.node_name)?;
        let pub_bytes = validate_wg_public_key(&req.public_key)?;
        let canonical_cidr = validate_ipv4_cidr(&req.pod_cidr)?;
        if req.endpoint.port() == 0 {
            return Err(WgMeshError::InvalidConfig(
                "peer endpoint port must be non-zero".into(),
            ));
        }

        let key = wg_mesh_peer_key(&req.node_name);
        let existing: Option<WgPeerRecord> = store
            .get(&key)
            .and_then(|e| serde_json::from_slice(&e.value).ok());

        let key_changed = existing
            .as_ref()
            .is_none_or(|e| e.public_key != req.public_key.trim());
        let endpoint_changed = existing
            .as_ref()
            .is_some_and(|e| e.endpoint != req.endpoint || e.nat_behind != req.nat_behind);

        let rev = self.revision.fetch_add(1, Ordering::AcqRel) + 1;
        let record = WgPeerRecord {
            node_name: req.node_name.clone(),
            public_key: req.public_key.trim().to_string(),
            endpoint: req.endpoint,
            pod_cidr: canonical_cidr,
            nat_behind: req.nat_behind,
            relay_endpoint: self.relay_endpoint,
            revision: rev,
            updated_at_unix: unix_now_secs(),
        };

        let payload = serde_json::to_vec(&record)
            .map_err(|e| WgMeshError::Store(format!("serialize peer record: {e}")))?;
        store
            .put(key, payload)
            .map_err(|e| WgMeshError::Store(e.to_string()))?;

        // Keep Kubernetes Node annotation in sync when the Node object exists.
        sync_node_pubkey_annotation(store, &record.node_name, &record.public_key);

        {
            let mut auth = self.authorized_peers.write();
            if let Some(prev) = &existing
                && prev.public_key != record.public_key
                && let Ok(old_id) = peer_id_from_pubkey(&prev.public_key)
            {
                auth.remove(&old_id);
            }
            auth.insert(peer_id_from_pubkey_bytes(&pub_bytes), record.endpoint);
        }

        if key_changed {
            self.metrics
                .key_exchanges_total
                .fetch_add(1, Ordering::Relaxed);
        }
        if endpoint_changed {
            self.metrics
                .endpoint_updates_total
                .fetch_add(1, Ordering::Relaxed);
        }

        Ok(self.list_peers(store, None))
    }

    /// Updates a registered peer's endpoint when its address or NAT status changes.
    pub fn update_endpoint(
        &self,
        store: &Store,
        req: WgEndpointUpdate,
    ) -> Result<WgPeerSetResponse, WgMeshError> {
        validate_node_name(&req.node_name)?;
        let pub_bytes = validate_wg_public_key(&req.public_key)?;
        if req.endpoint.port() == 0 {
            return Err(WgMeshError::InvalidConfig(
                "peer endpoint port must be non-zero".into(),
            ));
        }

        let key = wg_mesh_peer_key(&req.node_name);
        let entry = store
            .get(&key)
            .ok_or_else(|| WgMeshError::PeerNotFound(req.node_name.clone()))?;
        let mut record: WgPeerRecord = serde_json::from_slice(&entry.value)
            .map_err(|e| WgMeshError::Store(format!("decode peer record: {e}")))?;

        if record.public_key != req.public_key.trim() {
            return Err(WgMeshError::PublicKeyMismatch(req.node_name));
        }

        let changed = record.endpoint != req.endpoint
            || req.nat_behind.is_some_and(|nat| nat != record.nat_behind);

        record.endpoint = req.endpoint;
        if let Some(nat) = req.nat_behind {
            record.nat_behind = nat;
        }
        record.relay_endpoint = self.relay_endpoint;
        record.revision = self.revision.fetch_add(1, Ordering::AcqRel) + 1;
        record.updated_at_unix = unix_now_secs();

        let payload = serde_json::to_vec(&record)
            .map_err(|e| WgMeshError::Store(format!("serialize peer record: {e}")))?;
        store
            .put(key, payload)
            .map_err(|e| WgMeshError::Store(e.to_string()))?;

        self.authorized_peers
            .write()
            .insert(peer_id_from_pubkey_bytes(&pub_bytes), record.endpoint);

        if changed {
            self.metrics
                .endpoint_updates_total
                .fetch_add(1, Ordering::Relaxed);
        }

        Ok(self.list_peers(store, None))
    }

    /// Removes a peer from the WireGuard auto-mesh registry.
    pub fn unregister_peer(&self, store: &Store, node_name: &str) -> Result<bool, WgMeshError> {
        validate_node_name(node_name)?;
        let key = wg_mesh_peer_key(node_name);
        let existing: Option<WgPeerRecord> = store
            .get(&key)
            .and_then(|e| serde_json::from_slice(&e.value).ok());
        if existing.is_none() {
            return Ok(false);
        }
        store
            .delete(&key)
            .map_err(|e| WgMeshError::Store(e.to_string()))?;
        if let Some(prev) = existing
            && let Ok(id) = peer_id_from_pubkey(&prev.public_key)
        {
            self.authorized_peers.write().remove(&id);
        }
        self.revision.fetch_add(1, Ordering::AcqRel);
        Ok(true)
    }

    /// Lists all registered peers in deterministic order, optionally excluding `exclude_node`.
    pub fn list_peers(&self, store: &Store, exclude_node: Option<&str>) -> WgPeerSetResponse {
        let mut peers = peers_from_wg_mesh_store(store, exclude_node);
        for p in &mut peers {
            if p.relay_endpoint.is_none() {
                p.relay_endpoint = self.relay_endpoint;
            }
        }
        let max_rev = peers
            .iter()
            .map(|p| p.revision)
            .max()
            .unwrap_or(0)
            .max(self.revision.load(Ordering::Acquire));
        WgPeerSetResponse {
            cluster_revision: max_rev,
            relay_endpoint: self.relay_endpoint,
            peers,
        }
    }

    /// Rebuilds the in-memory authorized peer ID table from `Store`.
    /// Call this on startup or when peers are updated via the native binary store API.
    pub fn sync_authorized_peers(&self, store: &Store) -> usize {
        let peers = peers_from_wg_mesh_store(store, None);
        let mut auth = self.authorized_peers.write();
        auth.clear();
        for p in &peers {
            if let Ok(id) = peer_id_from_pubkey(&p.public_key) {
                auth.insert(id, p.endpoint);
            }
        }
        auth.len()
    }

    /// Returns the registered endpoint for an authorized relay peer ID, if present.
    pub fn authorized_endpoint(&self, peer_id: &[u8; 8]) -> Option<SocketAddr> {
        self.authorized_peers.read().get(peer_id).copied()
    }

    /// Renders Prometheus metrics for this registry using the current live peer count from `store`.
    pub fn render_prometheus(&self, store: &Store) -> String {
        let count = peers_from_wg_mesh_store(store, None).len();
        self.metrics.render_prometheus(true, count)
    }
}

/// Reads all valid `WgPeerRecord` entries under `wg-mesh/v1/peers/` from `store`.
pub fn peers_from_wg_mesh_store(store: &Store, exclude_node: Option<&str>) -> Vec<WgPeerRecord> {
    let mut map: BTreeMap<String, WgPeerRecord> = BTreeMap::new();
    for entry in store.list_prefix(WG_MESH_PEERS_PREFIX) {
        if let Ok(record) = serde_json::from_slice::<WgPeerRecord>(&entry.value) {
            if exclude_node.is_some_and(|ex| ex == record.node_name) {
                continue;
            }
            if validate_wg_public_key(&record.public_key).is_ok() {
                map.insert(record.node_name.clone(), record);
            }
        }
    }
    map.into_values().collect()
}

/// Renders the desired WireGuard overlay plan from auto-mesh peer records.
///
/// When either the local node or a remote peer reports `nat_behind` and a relay
/// endpoint is configured, the peer endpoint is routed via the control-plane
/// UDP relay fallback; otherwise direct peer-to-peer endpoints are configured.
pub fn render_wg_mesh_plan(
    cfg: &OverlayConfig,
    peers: &[WgPeerRecord],
    local_nat_behind: bool,
    cluster_relay: Option<SocketAddr>,
) -> Result<OverlayPlan, OverlayError> {
    cfg.validate()?;
    let dev = WIREGUARD_DEVICE;
    let key_file = cfg.wg_private_key_file.as_deref().unwrap_or_default();
    let port = cfg.wg_listen_port.to_string();
    let mtu = cfg.overlay_mtu().to_string();
    let device = vec![
        OverlayCommand::new("ip", &["link", "add", dev, "type", "wireguard"])
            .tolerating("File exists"),
        OverlayCommand::new(
            "wg",
            &["set", dev, "listen-port", &port, "private-key", key_file],
        ),
        OverlayCommand::new("ip", &["link", "set", dev, "mtu", &mtu]),
        OverlayCommand::new("ip", &["link", "set", dev, "up"]),
    ];

    let mut plan = OverlayPlan {
        device,
        ..OverlayPlan::default()
    };

    let mut sorted: BTreeMap<&str, &WgPeerRecord> = BTreeMap::new();
    for p in peers {
        sorted.insert(p.node_name.as_str(), p);
    }

    for p in sorted.into_values() {
        if p.node_name == cfg.local_node {
            continue;
        }
        if validate_wg_public_key(&p.public_key).is_err() {
            continue;
        }
        let Ok(cidr) = validate_ipv4_cidr(&p.pod_cidr) else {
            continue;
        };
        let effective_ep = if local_nat_behind || p.nat_behind {
            p.relay_endpoint.or(cluster_relay).unwrap_or(p.endpoint)
        } else {
            p.endpoint
        };
        let ep_str = format_socket_addr(effective_ep);
        plan.peers.insert(
            p.node_name.clone(),
            vec![
                OverlayCommand::new(
                    "wg",
                    &[
                        "set",
                        dev,
                        "peer",
                        &p.public_key,
                        "endpoint",
                        &ep_str,
                        "allowed-ips",
                        &cidr,
                        "persistent-keepalive",
                        "25",
                    ],
                ),
                OverlayCommand::new("ip", &["route", "replace", &cidr, "dev", dev]),
            ],
        );
        plan.removals.insert(
            p.node_name.clone(),
            vec![
                OverlayCommand::new("ip", &["route", "del", &cidr, "dev", dev])
                    .tolerating("No such process"),
                OverlayCommand::new("wg", &["set", dev, "peer", &p.public_key, "remove"])
                    .tolerating("Unable to modify"),
            ],
        );
    }
    Ok(plan)
}

fn format_socket_addr(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => format!("{v4}:{}", addr.port()),
        IpAddr::V6(v6) => format!("[{v6}]:{}", addr.port()),
    }
}

fn sync_node_pubkey_annotation(store: &Store, node_name: &str, pubkey: &str) {
    let node_key = format!("k8s/v1/nodes/_cluster/{node_name}").into_bytes();
    let Some(entry) = store.get(&node_key) else {
        return;
    };
    let Ok(mut node) = serde_json::from_slice::<serde_json::Value>(&entry.value) else {
        return;
    };
    let Some(meta) = node.get_mut("metadata").and_then(|m| m.as_object_mut()) else {
        return;
    };
    let annotations = meta
        .entry("annotations")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    if let Some(map) = annotations.as_object_mut() {
        let already = map
            .get(WG_PUBKEY_ANNOTATION)
            .and_then(serde_json::Value::as_str)
            == Some(pubkey);
        if !already {
            map.insert(
                WG_PUBKEY_ANNOTATION.to_string(),
                serde_json::Value::String(pubkey.to_string()),
            );
            if let Ok(bytes) = serde_json::to_vec(&node) {
                let _ = store.put(node_key, bytes);
            }
        }
    }
}

fn validate_node_name(name: &str) -> Result<(), WgMeshError> {
    if name.is_empty() || name.len() > 253 {
        return Err(WgMeshError::InvalidConfig(
            "node_name must be between 1 and 253 characters".into(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return Err(WgMeshError::InvalidConfig(format!(
            "node_name '{name}' contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_ipv4_cidr(cidr: &str) -> Result<String, WgMeshError> {
    let (ip_str, prefix_str) = cidr
        .trim()
        .split_once('/')
        .ok_or_else(|| WgMeshError::InvalidConfig(format!("invalid pod_cidr '{cidr}'")))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| WgMeshError::InvalidConfig(format!("invalid IPv4 in pod_cidr '{cidr}'")))?;
    let prefix: u32 = prefix_str
        .parse()
        .map_err(|_| WgMeshError::InvalidConfig(format!("invalid prefix in pod_cidr '{cidr}'")))?;
    if prefix == 0 || prefix > 32 {
        return Err(WgMeshError::InvalidConfig(format!(
            "pod_cidr prefix must be 1..=32, got {prefix}"
        )));
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    Ok(format!("{net}/{prefix}"))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Optional control-plane UDP NAT relay fallback
// ---------------------------------------------------------------------------

/// Framed UDP packet forwarded by `WgUdpRelay` between two authorized mesh peers.
///
/// The control plane never decrypts the payload; WireGuard end-to-end encryption
/// stays strictly between the two nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgRelayFrame {
    pub src_peer_id: [u8; 8],
    pub dst_peer_id: [u8; 8],
    pub payload: Vec<u8>,
}

impl WgRelayFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(WG_RELAY_HEADER_LEN + self.payload.len());
        buf.extend_from_slice(&WG_RELAY_MAGIC);
        buf.extend_from_slice(&self.src_peer_id);
        buf.extend_from_slice(&self.dst_peer_id);
        buf.extend_from_slice(&self.payload);
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WgMeshError> {
        if buf.len() < WG_RELAY_HEADER_LEN {
            return Err(WgMeshError::InvalidRelayFrame(format!(
                "frame too short: {} bytes",
                buf.len()
            )));
        }
        if buf[..4] != WG_RELAY_MAGIC {
            return Err(WgMeshError::InvalidRelayFrame("bad relay magic".into()));
        }
        let mut src_peer_id = [0u8; 8];
        let mut dst_peer_id = [0u8; 8];
        src_peer_id.copy_from_slice(&buf[4..12]);
        dst_peer_id.copy_from_slice(&buf[12..20]);
        Ok(Self {
            src_peer_id,
            dst_peer_id,
            payload: buf[20..].to_vec(),
        })
    }
}

/// Optional control-plane UDP relay for NAT-traversed node-to-node WireGuard mesh traffic.
///
/// Only forwards frames whose source and destination peer IDs are both registered
/// in `WgMeshRegistry`. Off by default unless `--wg-relay` is enabled.
pub struct WgUdpRelay {
    socket: UdpSocket,
    registry: Arc<WgMeshRegistry>,
}

impl WgUdpRelay {
    pub async fn bind(bind_addr: SocketAddr, registry: Arc<WgMeshRegistry>) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Self { socket, registry })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Runs the UDP relay loop until `shutdown` resolves.
    pub async fn run<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()>,
    {
        let mut sessions: HashMap<[u8; 8], SocketAddr> = HashMap::new();
        let mut buf = vec![0u8; WG_RELAY_MAX_PACKET];
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                recv = self.socket.recv_from(&mut buf) => {
                    let (n, src_addr) = match recv {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    };
                    let Ok(frame) = WgRelayFrame::decode(&buf[..n]) else {
                        self.registry
                            .metrics
                            .relay_dropped_packets_total
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if self.registry.authorized_endpoint(&frame.src_peer_id).is_none() {
                        self.registry
                            .metrics
                            .relay_dropped_packets_total
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // Refresh sender's NAT-observed address.
                    sessions.insert(frame.src_peer_id, src_addr);

                    // Empty payload is a NAT keepalive / session registration ping.
                    if frame.payload.is_empty() {
                        continue;
                    }

                    let Some(registered_dst) = self.registry.authorized_endpoint(&frame.dst_peer_id) else {
                        self.registry
                            .metrics
                            .relay_dropped_packets_total
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let target_addr = sessions
                        .get(&frame.dst_peer_id)
                        .copied()
                        .unwrap_or(registered_dst);

                    if self.socket.send_to(&buf[..n], target_addr).await.is_ok() {
                        self.registry
                            .metrics
                            .relay_packets_total
                            .fetch_add(1, Ordering::Relaxed);
                        self.registry
                            .metrics
                            .relay_bytes_total
                            .fetch_add(frame.payload.len() as u64, Ordering::Relaxed);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Async client helper for sending and receiving WireGuard packets through `WgUdpRelay`.
pub struct WgRelayClient {
    socket: UdpSocket,
    relay_addr: SocketAddr,
    local_peer_id: [u8; 8],
}

impl WgRelayClient {
    pub async fn bind(
        local_bind: SocketAddr,
        relay_addr: SocketAddr,
        local_peer_id: [u8; 8],
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(local_bind).await?;
        Ok(Self {
            socket,
            relay_addr,
            local_peer_id,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Sends an empty keepalive frame so the relay records this client's NAT-mapped address.
    pub async fn register_session(&self) -> io::Result<()> {
        let frame = WgRelayFrame {
            src_peer_id: self.local_peer_id,
            dst_peer_id: self.local_peer_id,
            payload: Vec::new(),
        };
        self.socket
            .send_to(&frame.encode(), self.relay_addr)
            .await?;
        Ok(())
    }

    /// Sends a payload to `dst_peer_id` via the control-plane relay.
    pub async fn send_to_peer(&self, dst_peer_id: [u8; 8], payload: &[u8]) -> io::Result<()> {
        let frame = WgRelayFrame {
            src_peer_id: self.local_peer_id,
            dst_peer_id,
            payload: payload.to_vec(),
        };
        self.socket
            .send_to(&frame.encode(), self.relay_addr)
            .await?;
        Ok(())
    }

    /// Receives the next relayed frame addressed to this client.
    pub async fn recv_frame(&self) -> Result<WgRelayFrame, WgMeshError> {
        let mut buf = vec![0u8; WG_RELAY_MAX_PACKET];
        let (n, _) = self.socket.recv_from(&mut buf).await?;
        WgRelayFrame::decode(&buf[..n])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tachyk_store::StoreConfig;

    fn test_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        (dir, store)
    }

    #[test]
    fn x25519_matches_rfc7748_test_vectors() {
        // RFC 7748 Section 6.1 test vector: Alice and Bob key agreement.
        let alice_priv: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let expected_alice_pub: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        let bob_priv: [u8; 32] = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80,
            0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27,
            0xff, 0x88, 0xe0, 0xeb,
        ];
        let expected_bob_pub: [u8; 32] = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        let expected_shared: [u8; 32] = [
            0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35,
            0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c,
            0x1e, 0x16, 0x17, 0x42,
        ];

        let alice = WgKeyPair::from_private_bytes(alice_priv);
        let bob = WgKeyPair::from_private_bytes(bob_priv);
        assert_eq!(alice.public_key_bytes(), &expected_alice_pub);
        assert_eq!(bob.public_key_bytes(), &expected_bob_pub);
        assert_eq!(x25519(&alice_priv, &expected_bob_pub), expected_shared);
        assert_eq!(x25519(&bob_priv, &expected_alice_pub), expected_shared);
    }

    #[test]
    fn ensure_local_keypair_creates_0600_and_reuses_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys/wg-mesh.key");

        let kp1 = ensure_local_keypair(&path).unwrap();
        assert_eq!(kp1.public_key_base64().len(), 44);
        assert_eq!(kp1.private_key_base64().len(), 44);
        assert_ne!(kp1.public_key_base64(), kp1.private_key_base64());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Subsequent load must preserve the exact same keypair.
        let kp2 = ensure_local_keypair(&path).unwrap();
        assert_eq!(kp1.public_key_base64(), kp2.public_key_base64());
        assert_eq!(kp1.private_key_base64(), kp2.private_key_base64());
    }

    #[test]
    fn registry_key_exchange_endpoint_rotation_and_metrics() {
        let (_dir, store) = test_store();
        let relay: SocketAddr = "203.0.113.10:51821".parse().unwrap();
        let reg = WgMeshRegistry::new(Some(relay));

        let kp_a = WgKeyPair::generate().unwrap();
        let kp_b = WgKeyPair::generate().unwrap();

        let resp_a = reg
            .register_peer(
                &store,
                WgPeerRegistration {
                    node_name: "worker-a".into(),
                    public_key: kp_a.public_key_base64(),
                    endpoint: "10.0.1.10:51820".parse().unwrap(),
                    pod_cidr: "10.244.1.0/24".into(),
                    nat_behind: false,
                },
            )
            .unwrap();
        assert_eq!(resp_a.peers.len(), 1);
        assert_eq!(resp_a.relay_endpoint, Some(relay));

        let resp_b = reg
            .register_peer(
                &store,
                WgPeerRegistration {
                    node_name: "worker-b".into(),
                    public_key: kp_b.public_key_base64(),
                    endpoint: "10.0.2.20:51820".parse().unwrap(),
                    pod_cidr: "10.244.2.0/24".into(),
                    nat_behind: true,
                },
            )
            .unwrap();
        assert_eq!(resp_b.peers.len(), 2);

        // Unauthorized endpoint update with wrong pubkey must fail.
        let err = reg
            .update_endpoint(
                &store,
                WgEndpointUpdate {
                    node_name: "worker-a".into(),
                    public_key: kp_b.public_key_base64(),
                    endpoint: "198.51.100.55:51820".parse().unwrap(),
                    nat_behind: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, WgMeshError::PublicKeyMismatch(_)));

        // Authorized endpoint update succeeds and increments counter.
        let updated = reg
            .update_endpoint(
                &store,
                WgEndpointUpdate {
                    node_name: "worker-a".into(),
                    public_key: kp_a.public_key_base64(),
                    endpoint: "198.51.100.55:51820".parse().unwrap(),
                    nat_behind: Some(false),
                },
            )
            .unwrap();
        let peer_a = updated
            .peers
            .iter()
            .find(|p| p.node_name == "worker-a")
            .unwrap();
        assert_eq!(peer_a.endpoint, "198.51.100.55:51820".parse().unwrap());

        let snap = reg.metrics().snapshot();
        assert_eq!(snap.key_exchanges_total, 2);
        assert_eq!(snap.endpoint_updates_total, 1);

        let prom = reg.render_prometheus(&store);
        assert!(prom.contains("tachyk_wg_mesh_enabled 1"));
        assert!(prom.contains("tachyk_wg_mesh_peers 2"));
        assert!(prom.contains("tachyk_wg_mesh_key_exchanges_total 2"));
        assert!(prom.contains("tachyk_wg_mesh_endpoint_updates_total 1"));

        // Verify plan rendering: worker-b is nat_behind, so worker-a routes to relay.
        let mut cfg = OverlayConfig::wireguard("worker-a", "198.51.100.55".parse().unwrap(), 1500);
        cfg.wg_private_key_file = Some("/var/lib/tachyk/wg-mesh.key".into());
        let plan = render_wg_mesh_plan(&cfg, &updated.peers, false, Some(relay)).unwrap();
        assert_eq!(plan.peers.len(), 1);
        let cmds_b = &plan.peers["worker-b"];
        assert!(cmds_b[0].args.contains(&"203.0.113.10:51821".to_string()));
        assert!(cmds_b[0].args.contains(&"10.244.2.0/24".to_string()));
    }

    #[tokio::test]
    async fn udp_relay_forwards_between_authorized_nat_peers_and_drops_unauthorized() {
        let (_dir, store) = test_store();
        let reg = WgMeshRegistry::new(None);

        let kp_a = WgKeyPair::generate().unwrap();
        let kp_b = WgKeyPair::generate().unwrap();
        let kp_rogue = WgKeyPair::generate().unwrap();

        reg.register_peer(
            &store,
            WgPeerRegistration {
                node_name: "nat-a".into(),
                public_key: kp_a.public_key_base64(),
                endpoint: "127.0.0.1:51820".parse().unwrap(),
                pod_cidr: "10.244.10.0/24".into(),
                nat_behind: true,
            },
        )
        .unwrap();
        reg.register_peer(
            &store,
            WgPeerRegistration {
                node_name: "nat-b".into(),
                public_key: kp_b.public_key_base64(),
                endpoint: "127.0.0.1:51821".parse().unwrap(),
                pod_cidr: "10.244.11.0/24".into(),
                nat_behind: true,
            },
        )
        .unwrap();

        let relay = WgUdpRelay::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&reg))
            .await
            .unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let relay_task = tokio::spawn(async move {
            let _ = relay
                .run(async {
                    let _ = stop_rx.await;
                })
                .await;
        });

        let client_a =
            WgRelayClient::bind("127.0.0.1:0".parse().unwrap(), relay_addr, kp_a.peer_id())
                .await
                .unwrap();
        let client_b =
            WgRelayClient::bind("127.0.0.1:0".parse().unwrap(), relay_addr, kp_b.peer_id())
                .await
                .unwrap();
        let rogue = WgRelayClient::bind(
            "127.0.0.1:0".parse().unwrap(),
            relay_addr,
            kp_rogue.peer_id(),
        )
        .await
        .unwrap();

        // Both NAT peers register their ephemeral UDP addresses with the relay.
        client_a.register_session().await.unwrap();
        client_b.register_session().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        // Rogue packet must be dropped.
        rogue
            .send_to_peer(kp_b.peer_id(), b"unauthorized")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(reg.metrics().snapshot().relay_dropped_packets_total, 1);

        // Authorized peer A -> peer B roundtrip through relay.
        client_a
            .send_to_peer(kp_b.peer_id(), b"wg-ciphertext-a-to-b")
            .await
            .unwrap();
        let rx_b = tokio::time::timeout(std::time::Duration::from_secs(2), client_b.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_b.src_peer_id, kp_a.peer_id());
        assert_eq!(rx_b.dst_peer_id, kp_b.peer_id());
        assert_eq!(rx_b.payload, b"wg-ciphertext-a-to-b");

        // Reply peer B -> peer A through relay.
        client_b
            .send_to_peer(kp_a.peer_id(), b"wg-ciphertext-b-to-a")
            .await
            .unwrap();
        let rx_a = tokio::time::timeout(std::time::Duration::from_secs(2), client_a.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_a.src_peer_id, kp_b.peer_id());
        assert_eq!(rx_a.payload, b"wg-ciphertext-b-to-a");

        let snap = reg.metrics().snapshot();
        assert_eq!(snap.relay_packets_total, 2);
        assert_eq!(snap.relay_bytes_total, 40);

        let _ = stop_tx.send(());
        let _ = relay_task.await;
    }
}
