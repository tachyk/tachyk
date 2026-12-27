use parking_lot::Mutex;
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const CACHE_SHARDS: usize = 16;
const MIN_POSITIVE_TTL_SECS: u32 = 1;
const MAX_POSITIVE_TTL_SECS: u32 = 3600;
const MIN_NEGATIVE_TTL_SECS: u32 = 1;
const MAX_NEGATIVE_TTL_SECS: u32 = 300;
const DEFAULT_NEGATIVE_TTL_SECS: u32 = 30;
const DNS_TYPE_SOA: u16 = 6;
const DNS_TYPE_OPT: u16 = 41;

/// Hot-reloaded DNS runtime configuration parsed from `kube-system/tachyk-dns`
/// or `kube-system/coredns` ConfigMaps (stub domains, custom upstreams, and static hosts).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsRuntimeConfig {
    /// Per-domain stub upstream resolvers, sorted by domain length descending (longest-suffix match).
    pub stub_domains: Vec<(String, Vec<SocketAddr>)>,
    /// Explicit cluster-wide upstream resolvers overriding host `/etc/resolv.conf`.
    pub upstream_nameservers: Vec<SocketAddr>,
    /// Static hostname -> IP address overrides (IPv4 and/or IPv6).
    pub hosts: HashMap<String, Vec<IpAddr>>,
}

impl DnsRuntimeConfig {
    /// Adds or replaces a stub-domain upstream mapping and preserves longest-suffix ordering.
    pub fn add_stub_domain(&mut self, domain: &str, upstreams: Vec<SocketAddr>) {
        let norm = normalize_domain(domain);
        if norm.is_empty() || upstreams.is_empty() {
            return;
        }
        self.stub_domains.retain(|(d, _)| d != &norm);
        self.stub_domains.push((norm, upstreams));
        self.sort_stub_domains();
    }

    /// Adds a static host override (deduplicated per hostname).
    pub fn add_host(&mut self, hostname: &str, ip: IpAddr) {
        let norm = normalize_domain(hostname);
        if norm.is_empty() {
            return;
        }
        let entry = self.hosts.entry(norm).or_default();
        if !entry.contains(&ip) {
            entry.push(ip);
        }
    }

    /// Returns the stub-domain upstreams matching `qname` by longest DNS label-boundary suffix.
    pub fn match_stub_domain(&self, qname: &str) -> Option<&[SocketAddr]> {
        let q = normalize_domain(qname);
        if q.is_empty() {
            return None;
        }
        for (domain, upstreams) in &self.stub_domains {
            if q == *domain
                || (q.len() > domain.len()
                    && q.ends_with(domain.as_str())
                    && q.as_bytes()[q.len() - domain.len() - 1] == b'.')
            {
                return Some(upstreams.as_slice());
            }
        }
        None
    }

    /// Looks up static host overrides for `qname`.
    pub fn lookup_host(&self, qname: &str) -> Option<&[IpAddr]> {
        let q = normalize_domain(qname);
        self.hosts.get(&q).map(Vec::as_slice)
    }

    /// Parses a Kubernetes `v1/ConfigMap` JSON object (`kube-system/tachyk-dns` or `kube-system/coredns`).
    ///
    /// Supported `data` keys:
    /// - `stubDomains`: JSON map `{"corp.internal": ["10.0.0.53", "10.0.0.54:5353"]}`
    /// - `upstreamNameservers`: JSON array `["1.1.1.1", "8.8.8.8:53"]`
    /// - `hosts`: `/etc/hosts`-style lines OR JSON map `{"db.internal": ["10.0.0.10"]}`
    /// - `Corefile`: CoreDNS Corefile (`forward`, stub server blocks, and `hosts { ... }` blocks)
    pub fn from_configmap_json(raw: &[u8]) -> Option<Self> {
        let obj: Value = serde_json::from_slice(raw).ok()?;
        let data = obj.get("data").and_then(Value::as_object)?;
        let mut cfg = Self::default();

        // 1. Parse CoreDNS Corefile first so explicit kube-dns keys override if both exist.
        if let Some(corefile) = data.get("Corefile").and_then(Value::as_str) {
            cfg.apply_corefile(corefile);
        }

        // 2. Parse kube-dns / tachyk-dns JSON keys.
        if let Some(stubs_str) = data.get("stubDomains").and_then(Value::as_str)
            && let Ok(map) = serde_json::from_str::<HashMap<String, Vec<String>>>(stubs_str)
        {
            for (domain, addrs) in map {
                let parsed: Vec<SocketAddr> = addrs
                    .iter()
                    .filter_map(|s| parse_nameserver_addr(s))
                    .collect();
                cfg.add_stub_domain(&domain, parsed);
            }
        }

        if let Some(up_str) = data.get("upstreamNameservers").and_then(Value::as_str)
            && let Ok(addrs) = serde_json::from_str::<Vec<String>>(up_str)
        {
            let parsed: Vec<SocketAddr> = addrs
                .iter()
                .filter_map(|s| parse_nameserver_addr(s))
                .collect();
            if !parsed.is_empty() {
                cfg.upstream_nameservers = parsed;
            }
        }

        if let Some(hosts_str) = data.get("hosts").and_then(Value::as_str) {
            cfg.apply_hosts_str(hosts_str);
        }

        cfg.sort_stub_domains();
        Some(cfg)
    }

    fn sort_stub_domains(&mut self) {
        self.stub_domains
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    }

    fn apply_hosts_str(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.starts_with('{')
            && let Ok(map) = serde_json::from_str::<HashMap<String, Vec<String>>>(trimmed)
        {
            for (host, ips) in map {
                for ip_str in ips {
                    if let Ok(ip) = ip_str.trim().parse::<IpAddr>() {
                        self.add_host(&host, ip);
                    }
                }
            }
            return;
        }
        for line in raw.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut tokens = line.split_whitespace();
            let Some(ip_tok) = tokens.next() else {
                continue;
            };
            let Ok(ip) = ip_tok.parse::<IpAddr>() else {
                continue;
            };
            for name in tokens {
                self.add_host(name, ip);
            }
        }
    }

    fn apply_corefile(&mut self, corefile: &str) {
        let mut current_zones: Vec<String> = Vec::new();
        let mut in_hosts_block = false;
        let mut brace_depth: usize = 0;

        for raw_line in corefile.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }

            if brace_depth == 0 {
                if let Some(header) = line.strip_suffix('{') {
                    current_zones = header
                        .split_whitespace()
                        .map(|tok| {
                            let zone = tok.split(':').next().unwrap_or(tok);
                            normalize_domain(zone)
                        })
                        .collect();
                    brace_depth = 1;
                    in_hosts_block = false;
                }
                continue;
            }

            if line == "}" {
                if in_hosts_block {
                    in_hosts_block = false;
                }
                brace_depth = brace_depth.saturating_sub(1);
                if brace_depth == 0 {
                    current_zones.clear();
                }
                continue;
            }

            if in_hosts_block {
                if line.starts_with("fallthrough") {
                    continue;
                }
                let mut tokens = line.split_whitespace();
                if let Some(ip_tok) = tokens.next()
                    && let Ok(ip) = ip_tok.parse::<IpAddr>()
                {
                    for name in tokens {
                        self.add_host(name, ip);
                    }
                }
                continue;
            }

            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }

            if tokens[0] == "hosts" && line.ends_with('{') {
                in_hosts_block = true;
                brace_depth += 1;
                continue;
            }

            if tokens[0] == "forward" && tokens.len() >= 3 {
                let target_zone = normalize_domain(tokens[1]);
                let mut addrs = Vec::new();
                for tok in &tokens[2..] {
                    if *tok == "{" {
                        brace_depth += 1;
                        break;
                    }
                    if let Some(sa) = parse_nameserver_addr(tok) {
                        addrs.push(sa);
                    }
                }
                if !addrs.is_empty() {
                    if target_zone.is_empty() {
                        // `forward . <addrs>` inside either root `.` block or a stub-domain block
                        let is_root =
                            current_zones.is_empty() || current_zones.iter().any(|z| z.is_empty());
                        if is_root {
                            self.upstream_nameservers = addrs;
                        } else {
                            for zone in &current_zones {
                                self.add_stub_domain(zone, addrs.clone());
                            }
                        }
                    } else {
                        self.add_stub_domain(&target_zone, addrs);
                    }
                }
            } else if line.ends_with('{') {
                brace_depth += 1;
            }
        }
    }
}

pub(crate) fn normalize_domain(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn parse_nameserver_addr(raw: &str) -> Option<SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    qname: String,
    qtype: u16,
    qclass: u16,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    wire: Vec<u8>,
    inserted_at: Instant,
    expires_at: Instant,
    last_used: u64,
}

struct CacheShard {
    entries: HashMap<CacheKey, CacheEntry>,
    seq: u64,
}

impl CacheShard {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            seq: 0,
        }
    }
}

/// Bounded, sharded in-memory LRU + TTL cache for external upstream DNS responses
/// (supporting both positive and RFC 2308 negative `NXDOMAIN` / `NODATA` caching).
pub struct DnsCache {
    shards: [Mutex<CacheShard>; CACHE_SHARDS],
    max_per_shard: usize,
    enabled: bool,
}

impl DnsCache {
    pub fn new(max_entries: usize) -> Self {
        let enabled = max_entries > 0;
        let max_per_shard = if enabled {
            (max_entries / CACHE_SHARDS).max(1)
        } else {
            0
        };
        Self {
            shards: std::array::from_fn(|_| Mutex::new(CacheShard::new())),
            max_per_shard,
            enabled,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().entries.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            shard.lock().entries.clear();
        }
    }

    /// Looks up a cached upstream DNS response, rewrites its transaction `id`, and decrements
    /// RR TTLs by elapsed wall-clock seconds.
    pub fn get(&self, qname: &str, qtype: u16, qclass: u16, id: u16) -> Option<Vec<u8>> {
        if !self.enabled {
            return None;
        }
        let key = CacheKey {
            qname: normalize_domain(qname),
            qtype,
            qclass,
        };
        let shard_idx = hash_cache_key(&key) % CACHE_SHARDS;
        let now = Instant::now();
        let mut shard = self.shards[shard_idx].lock();
        shard.seq = shard.seq.wrapping_add(1);
        let seq = shard.seq;
        let entry = shard.entries.get_mut(&key)?;
        if now >= entry.expires_at {
            shard.entries.remove(&key);
            return None;
        }
        entry.last_used = seq;
        let elapsed = now.saturating_duration_since(entry.inserted_at).as_secs() as u32;
        let mut wire = entry.wire.clone();
        if wire.len() >= 2 {
            wire[0..2].copy_from_slice(&id.to_be_bytes());
        }
        if elapsed > 0 {
            decrement_packet_ttls(&mut wire, elapsed);
        }
        Some(wire)
    }

    /// Inserts an upstream DNS response into the cache if it is cacheable (positive or negative).
    pub fn insert(&self, qname: &str, qtype: u16, qclass: u16, response_wire: &[u8]) {
        if !self.enabled || response_wire.len() < 12 {
            return;
        }
        let Some(ttl_secs) = compute_cache_ttl(response_wire) else {
            return;
        };
        let now = Instant::now();
        let key = CacheKey {
            qname: normalize_domain(qname),
            qtype,
            qclass,
        };
        let shard_idx = hash_cache_key(&key) % CACHE_SHARDS;
        let mut shard = self.shards[shard_idx].lock();
        shard.seq = shard.seq.wrapping_add(1);
        let seq = shard.seq;

        // Evict expired entries first, then LRU if still at capacity.
        if shard.entries.len() >= self.max_per_shard && !shard.entries.contains_key(&key) {
            shard.entries.retain(|_, v| now < v.expires_at);
            if shard.entries.len() >= self.max_per_shard
                && let Some(oldest_key) = shard
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.last_used)
                    .map(|(k, _)| k.clone())
            {
                shard.entries.remove(&oldest_key);
            }
        }

        shard.entries.insert(
            key,
            CacheEntry {
                wire: response_wire.to_vec(),
                inserted_at: now,
                expires_at: now + Duration::from_secs(u64::from(ttl_secs)),
                last_used: seq,
            },
        );
    }
}

fn hash_cache_key(key: &CacheKey) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.qname.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= u64::from(key.qtype);
    h = h.wrapping_mul(0x0100_0000_01b3);
    h ^= u64::from(key.qclass);
    h = h.wrapping_mul(0x0100_0000_01b3);
    h as usize
}

/// Computes the cache TTL for an upstream DNS response, returning `None` for uncacheable packets
/// (`SERVFAIL`, `REFUSED`, `FORMERR`, `NOTIMP`, or truncated `TC=1`).
fn compute_cache_ttl(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let tc = (flags & 0x0200) != 0;
    let rcode = flags & 0x000F;
    if tc {
        return None;
    }
    // Only cache NOERROR (0) and NXDOMAIN (3)
    if rcode != 0 && rcode != 3 {
        return None;
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return None;
        }
        pos += 4;
    }

    if rcode == 0 && ancount > 0 {
        let mut min_ttl = u32::MAX;
        for _ in 0..ancount {
            pos = skip_name(pkt, pos)?;
            if pos + 10 > pkt.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
            let ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
            let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
            pos += 10;
            if pos + rdlen > pkt.len() {
                return None;
            }
            if rtype != DNS_TYPE_OPT {
                min_ttl = min_ttl.min(ttl);
            }
            pos += rdlen;
        }
        if min_ttl == u32::MAX {
            return None;
        }
        return Some(min_ttl.clamp(MIN_POSITIVE_TTL_SECS, MAX_POSITIVE_TTL_SECS));
    }

    // Negative response: NXDOMAIN or NODATA (NOERROR with 0 answers).
    // Skip any answers (if any) and inspect Authority section for SOA minimum TTL (RFC 2308).
    for _ in 0..ancount {
        pos = skip_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        pos += rdlen;
    }

    let mut neg_ttl: Option<u32> = None;
    for _ in 0..nscount {
        pos = skip_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rr_ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        let rdata_start = pos + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == DNS_TYPE_SOA
            && let Some(soa_min) = parse_soa_minimum(pkt, rdata_start, rdlen)
        {
            neg_ttl = Some(rr_ttl.min(soa_min));
            break;
        }
        pos = rdata_start + rdlen;
    }

    let chosen = neg_ttl.unwrap_or(DEFAULT_NEGATIVE_TTL_SECS);
    Some(chosen.clamp(MIN_NEGATIVE_TTL_SECS, MAX_NEGATIVE_TTL_SECS))
}

fn parse_soa_minimum(pkt: &[u8], rdata_start: usize, rdlen: usize) -> Option<u32> {
    let end = rdata_start.checked_add(rdlen)?;
    if end > pkt.len() {
        return None;
    }
    let after_mname = skip_name(pkt, rdata_start)?;
    let after_rname = skip_name(pkt, after_mname)?;
    // SOA fixed fields: serial(4) + refresh(4) + retry(4) + expire(4) + minimum(4) = 20 bytes
    if after_rname + 20 > end {
        return None;
    }
    let min_off = after_rname + 16;
    Some(u32::from_be_bytes([
        pkt[min_off],
        pkt[min_off + 1],
        pkt[min_off + 2],
        pkt[min_off + 3],
    ]))
}

fn decrement_packet_ttls(pkt: &mut [u8], elapsed: u32) {
    if pkt.len() < 12 {
        return;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_name(pkt, pos) else {
            return;
        };
        if next + 4 > pkt.len() {
            return;
        }
        pos = next + 4;
    }
    for _ in 0..(ancount + nscount) {
        let Some(next) = skip_name(pkt, pos) else {
            return;
        };
        if next + 10 > pkt.len() {
            return;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        if rtype != DNS_TYPE_OPT {
            let ttl =
                u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
            let remaining = ttl.saturating_sub(elapsed).max(1);
            pkt[next + 4..next + 8].copy_from_slice(&remaining.to_be_bytes());
        }
        pos = next + 10 + rdlen;
        if pos > pkt.len() {
            return;
        }
    }
}

fn skip_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < pkt.len() && steps < 128 {
        steps += 1;
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if pos + 2 <= pkt.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
    None
}
