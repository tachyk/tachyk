use bytes::{BufMut, Bytes, BytesMut};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use thiserror::Error;

pub const SERVICES_PREFIX: &[u8] = b"services/";
const CODEC_VERSION: u8 = 1;

pub fn service_key(namespace: &str, name: &str) -> String {
    format!("services/{namespace}/{name}")
}

#[derive(Debug, Error)]
pub enum NetModelError {
    #[error("malformed service object: {0}")]
    Malformed(&'static str),
    #[error("unsupported service codec version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid UTF-8 string in service object")]
    InvalidUtf8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum LbPolicy {
    #[default]
    RoundRobin = 1,
    LeastConn = 2,
    ClientIp = 3,
}

impl LbPolicy {
    pub fn from_u8(v: u8) -> Result<Self, NetModelError> {
        match v {
            1 => Ok(Self::RoundRobin),
            2 => Ok(Self::LeastConn),
            3 => Ok(Self::ClientIp),
            _ => Err(NetModelError::Malformed("invalid lb policy")),
        }
    }
}

impl FromStr for LbPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "round-robin" | "roundrobin" | "rr" => Ok(Self::RoundRobin),
            "least-conn" | "leastconn" | "lc" => Ok(Self::LeastConn),
            "client-ip" | "clientip" => Ok(Self::ClientIp),
            other => Err(format!(
                "unknown lb policy '{other}' (expected: round-robin, least-conn)"
            )),
        }
    }
}

impl fmt::Display for LbPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RoundRobin => f.write_str("round-robin"),
            Self::LeastConn => f.write_str("least-conn"),
            Self::ClientIp => f.write_str("client-ip"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub namespace: String,
    pub name: String,
    pub cluster_ip: Ipv4Addr,
    pub port: u16,
    pub target_port: u16,
    pub selector: BTreeMap<String, String>,
    pub lb_policy: LbPolicy,
}

impl Service {
    pub fn key(&self) -> String {
        service_key(&self.namespace, &self.name)
    }

    pub fn is_headless(&self) -> bool {
        self.cluster_ip.is_unspecified()
    }

    pub fn matches_labels(&self, pod_labels: &BTreeMap<String, String>) -> bool {
        if self.selector.is_empty() {
            return false;
        }
        self.selector
            .iter()
            .all(|(k, v)| pod_labels.get(k).is_some_and(|pv| pv == v))
    }

    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(96);
        out.put_u8(CODEC_VERSION);
        put_str(&mut out, &self.namespace);
        put_str(&mut out, &self.name);
        out.put_slice(&self.cluster_ip.octets());
        out.put_u16_le(self.port);
        out.put_u16_le(self.target_port);
        out.put_u32_le(self.selector.len() as u32);
        for (k, v) in &self.selector {
            put_str(&mut out, k);
            put_str(&mut out, v);
        }
        out.put_u8(self.lb_policy as u8);
        out.freeze()
    }

    pub fn decode(data: &[u8]) -> Result<Self, NetModelError> {
        let mut pos = 0usize;
        let ver = take_u8(data, &mut pos)?;
        if ver != CODEC_VERSION {
            return Err(NetModelError::UnsupportedVersion(ver));
        }
        let namespace = take_str(data, &mut pos)?;
        let name = take_str(data, &mut pos)?;
        let ip_bytes = take_slice(data, &mut pos, 4)?;
        let cluster_ip = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
        let port = take_u16(data, &mut pos)?;
        let target_port = take_u16(data, &mut pos)?;
        let count = take_u32(data, &mut pos)? as usize;
        let mut selector = BTreeMap::new();
        for _ in 0..count {
            let k = take_str(data, &mut pos)?;
            let v = take_str(data, &mut pos)?;
            selector.insert(k, v);
        }
        let lb_policy = LbPolicy::from_u8(take_u8(data, &mut pos)?)?;
        Ok(Self {
            namespace,
            name,
            cluster_ip,
            port,
            target_port,
            selector,
            lb_policy,
        })
    }
}

/// 64-byte cache-line aligned atomic counter preventing false sharing across CPU cores.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct AlignedAtomicUsize(pub AtomicUsize);

impl AlignedAtomicUsize {
    #[inline]
    pub fn load(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fetch_add(&self, n: usize) -> usize {
        self.0.fetch_add(n, Ordering::Relaxed)
    }

    #[inline]
    pub fn fetch_sub(&self, n: usize) -> usize {
        self.0.fetch_sub(n, Ordering::Relaxed)
    }
}

#[derive(Debug, Clone)]
pub struct EndpointTarget {
    pub addr: SocketAddr,
    pub pod_key: String,
    pub active_conns: Arc<AlignedAtomicUsize>,
}

fn put_str(out: &mut BytesMut, s: &str) {
    out.put_u32_le(s.len() as u32);
    out.put_slice(s.as_bytes());
}

fn take_slice<'a>(data: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], NetModelError> {
    let end = pos
        .checked_add(n)
        .ok_or(NetModelError::Malformed("offset overflow"))?;
    if end > data.len() {
        return Err(NetModelError::Malformed("unexpected EOF"));
    }
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

fn take_u8(data: &[u8], pos: &mut usize) -> Result<u8, NetModelError> {
    Ok(take_slice(data, pos, 1)?[0])
}

fn take_u16(data: &[u8], pos: &mut usize) -> Result<u16, NetModelError> {
    Ok(u16::from_le_bytes(
        take_slice(data, pos, 2)?.try_into().expect("2"),
    ))
}

fn take_u32(data: &[u8], pos: &mut usize) -> Result<u32, NetModelError> {
    Ok(u32::from_le_bytes(
        take_slice(data, pos, 4)?.try_into().expect("4"),
    ))
}

fn take_str(data: &[u8], pos: &mut usize) -> Result<String, NetModelError> {
    let len = take_u32(data, pos)? as usize;
    let bytes = take_slice(data, pos, len)?;
    std::str::from_utf8(bytes)
        .map(ToOwned::to_owned)
        .map_err(|_| NetModelError::InvalidUtf8)
}
