use base64::Engine as _;
use bytes::Bytes;
use http::header::{
    CONNECTION, CONTENT_TYPE, HeaderName, HeaderValue, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_PROTOCOL, UPGRADE,
};
use http::{Method, Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tachyk_agent::streams::{
    ExecOutputChunk, ExecRequest, LogQuery, LogStreamKind, POD_EXEC_IN_PREFIX, POD_EXEC_OUT_PREFIX,
    POD_EXEC_REQ_PREFIX, PodExecSession, PodLogRegistry, RemoteExecOutputChunk, RemoteExecRequest,
    RemoteExecStdinChunk, detect_oci_container_root,
};
use tachyk_store::{Store, WatchEventKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::http_shim::{ShimBody, k8s_status_error_value};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub(crate) const EXEC_SUBPROTOCOLS: &[&str] =
    &["v5.channel.k8s.io", "v4.channel.k8s.io", "channel.k8s.io"];

pub(crate) const PORTFORWARD_SUBPROTOCOLS: &[&str] = &[
    "SPDY/3.1+portforward.k8s.io",
    "v5.channel.k8s.io",
    "v4.channel.k8s.io",
    "portforward.k8s.io",
];

pub(crate) const CHANNEL_STDIN: u8 = 0;
pub(crate) const CHANNEL_STDOUT: u8 = 1;
pub(crate) const CHANNEL_STDERR: u8 = 2;
pub(crate) const CHANNEL_ERROR: u8 = 3;
pub(crate) const CHANNEL_CLOSE: u8 = 255;

const WS_OP_CONTINUATION: u8 = 0x0;
const WS_OP_TEXT: u8 = 0x1;
const WS_OP_BINARY: u8 = 0x2;
const WS_OP_CLOSE: u8 = 0x8;
const WS_OP_PING: u8 = 0x9;
const WS_OP_PONG: u8 = 0xA;

/// Pure-Rust FIPS 180-4 SHA-1 used exclusively for RFC 6455 Sec-WebSocket-Accept derivation.
pub(crate) fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub(crate) fn websocket_accept_key(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + WS_GUID.len());
    combined.push_str(client_key.trim());
    combined.push_str(WS_GUID);
    let digest = sha1_digest(combined.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

pub(crate) fn negotiate_subprotocol(
    header_val: Option<&str>,
    supported: &[&'static str],
) -> Option<&'static str> {
    let offered: Vec<&str> = header_val?
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    supported
        .iter()
        .copied()
        .find(|proto| offered.iter().any(|o| o.eq_ignore_ascii_case(proto)))
}

pub(crate) fn is_websocket_upgrade(req: &Request<Incoming>) -> bool {
    let has_upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    has_upgrade && req.headers().contains_key(SEC_WEBSOCKET_KEY)
}

pub(crate) fn parse_query_multi(qs: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((percent_decode(k), percent_decode(v)));
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) async fn write_ws_frame<W>(io: &mut W, opcode: u8, payload: &[u8]) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        header.push(len as u8);
    } else if len <= 0xFFFF {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    io.write_all(&header).await?;
    io.write_all(payload).await?;
    io.flush().await
}

pub(crate) async fn write_ws_channel_frame<W>(
    io: &mut W,
    channel: u8,
    data: &[u8],
) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut frame = Vec::with_capacity(1 + data.len());
    frame.push(channel);
    frame.extend_from_slice(data);
    write_ws_frame(io, WS_OP_BINARY, &frame).await
}

/// Cancel-safe buffered RFC 6455 WebSocket frame reader safe for use inside `tokio::select!`.
#[derive(Default)]
struct WsFrameReader {
    buf: Vec<u8>,
}

impl WsFrameReader {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }

    fn try_parse_frame(&mut self) -> std::io::Result<Option<(u8, Vec<u8>)>> {
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let opcode = self.buf[0] & 0x0F;
        let masked = (self.buf[1] & 0x80) != 0;
        let len7 = (self.buf[1] & 0x7F) as usize;
        let (payload_len, mut pos) = if len7 == 126 {
            if self.buf.len() < 4 {
                return Ok(None);
            }
            (u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize, 4)
        } else if len7 == 127 {
            if self.buf.len() < 10 {
                return Ok(None);
            }
            let len64 = u64::from_be_bytes([
                self.buf[2],
                self.buf[3],
                self.buf[4],
                self.buf[5],
                self.buf[6],
                self.buf[7],
                self.buf[8],
                self.buf[9],
            ]);
            if len64 > 16 * 1024 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "websocket frame exceeds maximum size",
                ));
            }
            (len64 as usize, 10)
        } else {
            (len7, 2)
        };
        if payload_len > 16 * 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "websocket frame exceeds maximum size",
            ));
        }
        let mask_len = if masked { 4 } else { 0 };
        let total = pos + mask_len + payload_len;
        if self.buf.len() < total {
            return Ok(None);
        }
        let mask = if masked {
            let m = [
                self.buf[pos],
                self.buf[pos + 1],
                self.buf[pos + 2],
                self.buf[pos + 3],
            ];
            pos += 4;
            Some(m)
        } else {
            None
        };
        let mut payload = self.buf[pos..pos + payload_len].to_vec();
        self.buf.drain(..total);
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }
        Ok(Some((opcode, payload)))
    }

    async fn read_frame<R>(&mut self, io: &mut R) -> std::io::Result<Option<(u8, Vec<u8>)>>
    where
        R: tokio::io::AsyncRead + Unpin,
    {
        loop {
            if let Some(frame) = self.try_parse_frame()? {
                return Ok(Some(frame));
            }
            let mut tmp = [0u8; 4096];
            let n = io.read(&mut tmp).await?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

#[cfg(test)]
pub(crate) async fn read_ws_frame<R>(io: &mut R) -> std::io::Result<Option<(u8, Vec<u8>)>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut hdr = [0u8; 2];
    match io.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let mut payload_len = (hdr[1] & 0x7F) as u64;
    if payload_len == 126 {
        let mut ext = [0u8; 2];
        io.read_exact(&mut ext).await?;
        payload_len = u16::from_be_bytes(ext) as u64;
    } else if payload_len == 127 {
        let mut ext = [0u8; 8];
        io.read_exact(&mut ext).await?;
        payload_len = u64::from_be_bytes(ext);
    }
    if payload_len > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "websocket frame exceeds maximum size",
        ));
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        io.read_exact(&mut m).await?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len as usize];
    if !payload.is_empty() {
        io.read_exact(&mut payload).await?;
    }
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok(Some((opcode, payload)))
}

fn json_err_response(
    status: StatusCode,
    reason: &str,
    message: &str,
    version: Version,
) -> Response<ShimBody> {
    let val = k8s_status_error_value(status.as_u16(), reason, message);
    let body = Bytes::from(serde_json::to_vec(&val).unwrap_or_default());
    let mut resp = Response::new(ShimBody::Full(Some(body)));
    *resp.status_mut() = status;
    *resp.version_mut() = version;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OciExecTarget {
    pub binary: String,
    pub container_id: String,
    pub root: Option<String>,
}

fn load_pod_and_ephemeral_statuses(
    store: &Store,
    ns: &str,
    name: &str,
) -> Vec<crate::pod_bridge::AgentContainerStatus> {
    let mut statuses = Vec::new();
    let key = crate::pod_bridge::pod_containers_key(ns, name);
    if let Some(entry) = store.get(key.as_bytes())
        && let Ok(mut list) =
            serde_json::from_slice::<Vec<crate::pod_bridge::AgentContainerStatus>>(&entry.value)
    {
        statuses.append(&mut list);
    }
    let eph_key = crate::pod_bridge::pod_ephemeral_statuses_key(ns, name);
    if let Some(entry) = store.get(eph_key.as_bytes())
        && let Ok(mut list) =
            serde_json::from_slice::<Vec<crate::pod_bridge::AgentContainerStatus>>(&entry.value)
    {
        statuses.append(&mut list);
    }
    statuses
}

pub(crate) fn resolve_container_exec_target(
    store: &Store,
    ns: &str,
    name: &str,
    container: Option<&str>,
) -> Option<OciExecTarget> {
    let statuses = load_pod_and_ephemeral_statuses(store, ns, name);
    let target = match container.filter(|c| !c.is_empty()) {
        Some(cname) => statuses.iter().find(|s| s.name == cname),
        None => statuses.first(),
    }?;
    if target.state == "terminated" {
        return None;
    }
    let binary = target
        .oci_binary
        .as_deref()
        .filter(|s| !s.is_empty())?
        .to_string();
    let container_id = target
        .oci_container_id
        .as_deref()
        .filter(|s| !s.is_empty())?
        .to_string();
    let root = target
        .oci_root
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    Some(OciExecTarget {
        binary,
        container_id,
        root,
    })
}

pub(crate) fn build_oci_exec_command(target: &OciExecTarget, command: &[String]) -> Vec<String> {
    let mut argv = Vec::with_capacity(command.len() + 5);
    argv.push(target.binary.clone());
    if let Some(ref root) = target.root {
        argv.push("--root".to_string());
        argv.push(root.clone());
    }
    argv.push("exec".to_string());
    argv.push(target.container_id.clone());
    argv.extend(command.iter().cloned());
    argv
}

fn resolve_pod_node_name(store: &Store, ns: &str, name: &str) -> Option<String> {
    let k8s_key = format!("k8s/v1/pods/{ns}/{name}");
    if let Some(entry) = store.get(k8s_key.as_bytes())
        && let Ok(val) = serde_json::from_slice::<Value>(&entry.value)
        && let Some(nn) = val
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        return Some(nn.to_string());
    }
    let native_key = format!("pods/{ns}/{name}");
    if let Some(entry) = store.get(native_key.as_bytes())
        && let Ok(pod) = tachyk_scheduler::Pod::decode(&entry.value)
    {
        return pod.node_name.filter(|s| !s.is_empty());
    }
    None
}

fn read_synced_pod_log(
    store: &Store,
    ns: &str,
    name: &str,
    container: Option<&str>,
) -> Option<String> {
    if let Some(c) = container.filter(|s| !s.is_empty()) {
        let key = format!("pod_logs/{ns}/{name}/{c}");
        if let Some(entry) = store.get(key.as_bytes()) {
            return Some(String::from_utf8_lossy(&entry.value).into_owned());
        }
        return None;
    }
    let prefix = format!("pod_logs/{ns}/{name}/");
    store
        .list_prefix(prefix.as_bytes())
        .into_iter()
        .next()
        .map(|entry| String::from_utf8_lossy(&entry.value).into_owned())
}

fn resolve_container_log_info(
    store: &Store,
    ns: &str,
    name: &str,
    container: Option<&str>,
) -> Option<(String, bool)> {
    let statuses = load_pod_and_ephemeral_statuses(store, ns, name);
    let target = match container.filter(|c| !c.is_empty()) {
        Some(cname) => statuses.iter().find(|s| s.name == cname),
        None => statuses.first(),
    }?;
    let path = target.log_path.clone()?;
    let terminated = target.state == "terminated";
    Some((path, terminated))
}

fn truncate_log_bytes(s: String, limit_bytes: Option<usize>) -> String {
    let Some(limit) = limit_bytes else {
        return s;
    };
    if s.len() <= limit {
        return s;
    }
    let mut end = limit;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn has_rfc3339_prefix(line: &str) -> bool {
    let b = line.as_bytes();
    if b.len() < 20 {
        return false;
    }
    b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && (b[10] == b'T' || b[10] == b't')
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
}

fn now_epoch_ns() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

fn current_utc_year_month() -> (i64, u32) {
    let total_secs = (now_epoch_ns() / 1_000_000_000) as u64;
    let days = (total_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32)
}

fn format_rfc3339_utc_ns(epoch_ns: u128) -> String {
    let total_secs = (epoch_ns / 1_000_000_000) as u64;
    let nanos = (epoch_ns % 1_000_000_000) as u32;
    let days = (total_secs / 86_400) as i64;
    let rem = total_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

fn format_rfc3339_utc_now() -> String {
    format_rfc3339_utc_ns(now_epoch_ns())
}

/// Parses an RFC3339 / RFC3339Nano timestamp (with `Z` or `±HH:MM` offset) into UTC epoch nanoseconds.
pub(crate) fn parse_rfc3339_to_epoch_ns(s: &str) -> Option<u128> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u64 = s[11..13].parse().ok()?;
    let minute: u64 = s[14..16].parse().ok()?;
    let second: u64 = s[17..19].parse().ok()?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut idx = 19;
    let mut nanos: u64 = 0;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        let frac = &s[start..idx];
        if frac.is_empty() {
            return None;
        }
        let mut scale: u64 = 100_000_000;
        for ch in frac.bytes().take(9) {
            nanos += u64::from(ch - b'0') * scale;
            scale /= 10;
        }
    }
    let tz_offset_secs: i64 = if idx < b.len() && (b[idx] == b'Z' || b[idx] == b'z') {
        0
    } else if idx + 6 <= b.len() && (b[idx] == b'+' || b[idx] == b'-') && b[idx + 3] == b':' {
        let sign: i64 = if b[idx] == b'+' { 1 } else { -1 };
        let off_h: i64 = s[idx + 1..idx + 3].parse().ok()?;
        let off_m: i64 = s[idx + 4..idx + 6].parse().ok()?;
        sign * (off_h * 3_600 + off_m * 60)
    } else {
        return None;
    };
    let days = days_from_civil(year, month, day)?;
    let secs = days * 86_400 + (hour * 3_600 + minute * 60 + second) as i64 - tz_offset_secs;
    if secs < 0 {
        return None;
    }
    Some(u128::from(secs as u64) * 1_000_000_000 + u128::from(nanos))
}

/// Extracts a UTC epoch-nanosecond timestamp from either an RFC3339 prefix or a Kubernetes
/// klog prefix (`[IWEF]MMDD HH:MM:SS.uuuuuu ...`).
fn extract_line_timestamp_ns(line: &str, ref_year: i64, ref_month: u32) -> Option<u128> {
    if has_rfc3339_prefix(line) {
        let token = line.split_whitespace().next()?;
        return parse_rfc3339_to_epoch_ns(token);
    }
    let b = line.as_bytes();
    if b.len() >= 14
        && matches!(b[0], b'I' | b'W' | b'E' | b'F')
        && b[1..5].iter().all(u8::is_ascii_digit)
        && b[5] == b' '
        && b[6..8].iter().all(u8::is_ascii_digit)
        && b[8] == b':'
        && b[9..11].iter().all(u8::is_ascii_digit)
        && b[11] == b':'
        && b[12..14].iter().all(u8::is_ascii_digit)
    {
        let month: u32 = line[1..3].parse().ok()?;
        let day: u32 = line[3..5].parse().ok()?;
        let hour: u64 = line[6..8].parse().ok()?;
        let minute: u64 = line[9..11].parse().ok()?;
        let second: u64 = line[12..14].parse().ok()?;
        if hour > 23 || minute > 59 || second > 60 {
            return None;
        }
        let mut nanos: u64 = 0;
        if b.len() > 14 && b[14] == b'.' {
            let mut idx = 15;
            let mut scale: u64 = 100_000_000;
            while idx < b.len() && b[idx].is_ascii_digit() {
                if scale > 0 {
                    nanos += u64::from(b[idx] - b'0') * scale;
                    scale /= 10;
                }
                idx += 1;
            }
        }
        // Handle Dec/Jan year rollover cleanly.
        let year = if ref_month == 1 && month == 12 {
            ref_year - 1
        } else if ref_month == 12 && month == 1 {
            ref_year + 1
        } else {
            ref_year
        };
        let days = days_from_civil(year, month, day)?;
        let secs = days * 86_400 + (hour * 3_600 + minute * 60 + second) as i64;
        if secs < 0 {
            return None;
        }
        return Some(u128::from(secs as u64) * 1_000_000_000 + u128::from(nanos));
    }
    None
}

fn format_file_log_bytes(
    raw: &str,
    tail_lines: Option<usize>,
    since_cutoff_ns: Option<u128>,
    limit_bytes: Option<usize>,
    timestamps: bool,
) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let trailing_newline = raw.ends_with('\n');
    let (ref_year, ref_month) = current_utc_year_month();
    let all_lines: Vec<&str> = raw.lines().collect();
    let lines: Vec<(&str, Option<u128>)> = if let Some(cutoff_ns) = since_cutoff_ns {
        let parsed: Vec<(&str, Option<u128>)> = all_lines
            .iter()
            .map(|&l| (l, extract_line_timestamp_ns(l, ref_year, ref_month)))
            .collect();
        let any_ts = parsed.iter().any(|(_, ts)| ts.is_some());
        if any_ts {
            let mut out = Vec::with_capacity(parsed.len());
            let mut keeping = false;
            for (line, ts) in parsed {
                match ts {
                    Some(t) => {
                        keeping = t >= cutoff_ns;
                        if keeping {
                            out.push((line, Some(t)));
                        }
                    }
                    None if keeping => out.push((line, None)),
                    None => {}
                }
            }
            out
        } else {
            parsed
        }
    } else {
        all_lines
            .into_iter()
            .map(|l| {
                let ts = if timestamps {
                    extract_line_timestamp_ns(l, ref_year, ref_month)
                } else {
                    None
                };
                (l, ts)
            })
            .collect()
    };
    let selected: &[(&str, Option<u128>)] = match tail_lines {
        None => &lines,
        Some(0) => &[],
        Some(n) => {
            let start = lines.len().saturating_sub(n);
            &lines[start..]
        }
    };
    let out = if selected.is_empty() {
        String::new()
    } else if timestamps {
        let fallback_ts = format_rfc3339_utc_now();
        let mut buf = String::with_capacity(raw.len() + selected.len() * (fallback_ts.len() + 2));
        for (idx, (line, parsed_ts)) in selected.iter().enumerate() {
            if idx > 0 {
                buf.push('\n');
            }
            if has_rfc3339_prefix(line) {
                buf.push_str(line);
            } else {
                match parsed_ts {
                    Some(ns) => buf.push_str(&format_rfc3339_utc_ns(*ns)),
                    None => buf.push_str(&fallback_ts),
                }
                buf.push(' ');
                buf.push_str(line);
            }
        }
        if trailing_newline || tail_lines.is_some() || since_cutoff_ns.is_some() {
            buf.push('\n');
        }
        buf
    } else if tail_lines.is_none() && since_cutoff_ns.is_none() {
        raw.to_string()
    } else {
        let mut joined = selected
            .iter()
            .map(|(l, _)| *l)
            .collect::<Vec<_>>()
            .join("\n");
        joined.push('\n');
        joined
    };
    truncate_log_bytes(out, limit_bytes)
}

pub(crate) async fn handle_pod_log(
    mut req: Request<Incoming>,
    store: &Arc<Store>,
    log_registry: &Arc<PodLogRegistry>,
    ns: &str,
    name: &str,
    query: &HashMap<String, String>,
    version: Version,
) -> Response<ShimBody> {
    let pod_key = format!("k8s/v1/pods/{ns}/{name}");
    if store.get(pod_key.as_bytes()).is_none() {
        return json_err_response(
            StatusCode::NOT_FOUND,
            "NotFound",
            &format!("pods \"{name}\" not found"),
            version,
        );
    }

    let container = query.get("container").map(String::as_str);
    let limit_bytes = query
        .get("limitBytes")
        .and_then(|v| v.parse::<usize>().ok());
    let since_seconds = query
        .get("sinceSeconds")
        .and_then(|v| v.parse::<u64>().ok());
    let since_time_ns = query
        .get("sinceTime")
        .and_then(|v| parse_rfc3339_to_epoch_ns(v));
    let since_cutoff_ns = since_time_ns.or_else(|| {
        since_seconds.map(|secs| now_epoch_ns().saturating_sub(u128::from(secs) * 1_000_000_000))
    });
    let log_query = LogQuery {
        tail_lines: query.get("tailLines").and_then(|v| v.parse::<usize>().ok()),
        since_seconds,
        since_time_ns,
        timestamps: query
            .get("timestamps")
            .is_some_and(|v| v == "true" || v == "1"),
        follow: query.get("follow").is_some_and(|v| v == "true" || v == "1"),
    };

    if is_websocket_upgrade(&req) {
        let client_key = req
            .headers()
            .get(SEC_WEBSOCKET_KEY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let accept_key = websocket_accept_key(&client_key);
        let negotiated = negotiate_subprotocol(
            req.headers()
                .get(SEC_WEBSOCKET_PROTOCOL)
                .and_then(|v| v.to_str().ok()),
            &["binary.k8s.io", "base64.binary.k8s.io"],
        );
        let on_upgrade = hyper::upgrade::on(&mut req);
        let store_clone = Arc::clone(store);
        let logs = Arc::clone(log_registry);
        let ns_owned = ns.to_string();
        let name_owned = name.to_string();
        let container_owned = container.map(ToString::to_string);
        let tail_lines = log_query.tail_lines;
        let follow = log_query.follow;
        let timestamps = log_query.timestamps;

        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            let mut ws = TokioIo::new(upgraded);
            let opcode = if negotiated == Some("binary.k8s.io") {
                WS_OP_BINARY
            } else {
                WS_OP_TEXT
            };
            let use_base64 = negotiated == Some("base64.binary.k8s.io");

            let registry_key = match container_owned.as_deref() {
                Some(c) if !c.is_empty() => format!("pods/{ns_owned}/{name_owned}/{c}"),
                _ => format!("pods/{ns_owned}/{name_owned}"),
            };
            let buf = if let Some(b) = logs.get(&registry_key).await {
                Some(b)
            } else if container_owned.is_some() {
                logs.get(&format!("pods/{ns_owned}/{name_owned}")).await
            } else {
                None
            };

            let send_chunk = |data: &[u8]| -> Vec<u8> {
                if use_base64 {
                    base64::engine::general_purpose::STANDARD
                        .encode(data)
                        .into_bytes()
                } else {
                    data.to_vec()
                }
            };

            if let Some(b) = buf {
                if follow {
                    let (snapshot, mut rx) = b.follow(&log_query);
                    for line in snapshot {
                        let mut out = line.into_bytes();
                        out.push(b'\n');
                        let payload = send_chunk(&out);
                        if write_ws_frame(&mut ws, opcode, &payload).await.is_err() {
                            return;
                        }
                    }
                    while let Ok(entry) = rx.recv().await {
                        let mut out = entry.format_line(timestamps).into_bytes();
                        out.push(b'\n');
                        let payload = send_chunk(&out);
                        if write_ws_frame(&mut ws, opcode, &payload).await.is_err() {
                            return;
                        }
                    }
                } else {
                    let lines = b.query(&log_query);
                    if !lines.is_empty() {
                        let mut s = lines.join("\n");
                        s.push('\n');
                        let payload = send_chunk(s.as_bytes());
                        let _ = write_ws_frame(&mut ws, opcode, &payload).await;
                    }
                }
            } else {
                let raw = if let Some((log_path, _)) = resolve_container_log_info(
                    &store_clone,
                    &ns_owned,
                    &name_owned,
                    container_owned.as_deref(),
                ) {
                    std::fs::read(&log_path)
                        .ok()
                        .filter(|b| !b.is_empty())
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .or_else(|| {
                            read_synced_pod_log(
                                &store_clone,
                                &ns_owned,
                                &name_owned,
                                container_owned.as_deref(),
                            )
                        })
                        .unwrap_or_default()
                } else {
                    read_synced_pod_log(
                        &store_clone,
                        &ns_owned,
                        &name_owned,
                        container_owned.as_deref(),
                    )
                    .unwrap_or_default()
                };
                let body_text = format_file_log_bytes(
                    &raw,
                    tail_lines,
                    since_cutoff_ns,
                    limit_bytes,
                    timestamps,
                );
                if !body_text.is_empty() {
                    let payload = send_chunk(body_text.as_bytes());
                    let _ = write_ws_frame(&mut ws, opcode, &payload).await;
                }
            }
            let _ = write_ws_frame(&mut ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
        });

        let mut resp = Response::new(ShimBody::Full(None));
        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *resp.version_mut() = version;
        resp.headers_mut()
            .insert(UPGRADE, HeaderValue::from_static("websocket"));
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        if let Ok(val) = HeaderValue::from_str(&accept_key) {
            resp.headers_mut().insert(SEC_WEBSOCKET_ACCEPT, val);
        }
        if let Some(proto) = negotiated {
            resp.headers_mut()
                .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(proto));
        }
        return resp;
    }

    let registry_key = match container {
        Some(c) if !c.is_empty() => format!("pods/{ns}/{name}/{c}"),
        _ => format!("pods/{ns}/{name}"),
    };

    let buf = if let Some(b) = log_registry.get(&registry_key).await {
        Some(b)
    } else if container.is_some() {
        log_registry.get(&format!("pods/{ns}/{name}")).await
    } else {
        None
    };

    // Prefer disk-backed container logs written by tachyk-agent when no in-memory buffer exists.
    if buf.is_none()
        && let Some((log_path, initially_terminated)) =
            resolve_container_log_info(store, ns, name, container)
    {
        if !log_query.follow || initially_terminated {
            let raw = std::fs::read(&log_path)
                .ok()
                .filter(|b| !b.is_empty())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .or_else(|| read_synced_pod_log(store, ns, name, container))
                .unwrap_or_default();
            let body_text = format_file_log_bytes(
                &raw,
                log_query.tail_lines,
                since_cutoff_ns,
                limit_bytes,
                log_query.timestamps,
            );
            let len = body_text.len();
            let mut resp = Response::new(ShimBody::Full(Some(Bytes::from(body_text))));
            *resp.status_mut() = StatusCode::OK;
            *resp.version_mut() = version;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
                resp.headers_mut().insert(http::header::CONTENT_LENGTH, hv);
            }
            return resp;
        }

        // Follow mode: stream existing content and poll local file or store-synced remote logs until termination.
        let (tx, body_rx) = mpsc::channel::<Bytes>(64);
        let containers_key = crate::pod_bridge::pod_containers_key(ns, name);
        let cname_owned = container.map(ToString::to_string);
        let ns_owned = ns.to_string();
        let name_owned = name.to_string();
        let store_clone = Arc::clone(store);
        let tail_lines = log_query.tail_lines;
        let timestamps = log_query.timestamps;
        tokio::spawn(async move {
            let read_current =
                |st: &Store, lp: &str, ns: &str, nm: &str, cn: Option<&str>| -> Vec<u8> {
                    if let Ok(bytes) = std::fs::read(lp)
                        && !bytes.is_empty()
                    {
                        return bytes;
                    }
                    read_synced_pod_log(st, ns, nm, cn)
                        .map(String::into_bytes)
                        .unwrap_or_default()
                };
            let mut remaining = limit_bytes;
            let mut offset = 0usize;
            let initial = read_current(
                &store_clone,
                &log_path,
                &ns_owned,
                &name_owned,
                cname_owned.as_deref(),
            );
            if !initial.is_empty() {
                offset = initial.len();
                let text = String::from_utf8_lossy(&initial);
                let out = format_file_log_bytes(
                    &text,
                    tail_lines,
                    since_cutoff_ns,
                    remaining,
                    timestamps,
                );
                if let Some(ref mut rem) = remaining {
                    *rem = rem.saturating_sub(out.len());
                }
                if !out.is_empty() && tx.send(Bytes::from(out)).await.is_err() {
                    return;
                }
                if remaining == Some(0) {
                    return;
                }
            }
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let bytes = read_current(
                    &store_clone,
                    &log_path,
                    &ns_owned,
                    &name_owned,
                    cname_owned.as_deref(),
                );
                if bytes.len() > offset {
                    let raw_slice = &bytes[offset..];
                    offset = bytes.len();
                    let formatted = if timestamps {
                        let text = String::from_utf8_lossy(raw_slice);
                        format_file_log_bytes(&text, None, None, remaining, true).into_bytes()
                    } else {
                        let mut s = raw_slice.to_vec();
                        if let Some(rem) = remaining
                            && s.len() > rem
                        {
                            s.truncate(rem);
                        }
                        s
                    };
                    if let Some(ref mut rem) = remaining {
                        if *rem == 0 {
                            return;
                        }
                        *rem = rem.saturating_sub(formatted.len());
                    }
                    let chunk = Bytes::from(formatted);
                    if tx.send(chunk).await.is_err() {
                        return;
                    }
                    if remaining == Some(0) {
                        return;
                    }
                }
                let terminated = store_clone
                    .get(containers_key.as_bytes())
                    .and_then(|e| {
                        serde_json::from_slice::<Vec<crate::pod_bridge::AgentContainerStatus>>(
                            &e.value,
                        )
                        .ok()
                    })
                    .and_then(|statuses| match cname_owned.as_deref() {
                        Some(cn) if !cn.is_empty() => statuses.into_iter().find(|s| s.name == cn),
                        _ => statuses.into_iter().next(),
                    })
                    .is_some_and(|s| s.state == "terminated");
                if terminated {
                    let final_bytes = read_current(
                        &store_clone,
                        &log_path,
                        &ns_owned,
                        &name_owned,
                        cname_owned.as_deref(),
                    );
                    if final_bytes.len() > offset {
                        let _ = tx
                            .send(Bytes::copy_from_slice(&final_bytes[offset..]))
                            .await;
                    }
                    break;
                }
            }
        });
        let mut resp = Response::new(ShimBody::Stream(body_rx));
        *resp.status_mut() = StatusCode::OK;
        *resp.version_mut() = version;
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        return resp;
    }

    if buf.is_none()
        && !log_query.follow
        && let Some(raw) = read_synced_pod_log(store, ns, name, container)
        && !raw.is_empty()
    {
        let body_text = format_file_log_bytes(
            &raw,
            log_query.tail_lines,
            since_cutoff_ns,
            limit_bytes,
            log_query.timestamps,
        );
        let len = body_text.len();
        let mut resp = Response::new(ShimBody::Full(Some(Bytes::from(body_text))));
        *resp.status_mut() = StatusCode::OK;
        *resp.version_mut() = version;
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
            resp.headers_mut().insert(http::header::CONTENT_LENGTH, hv);
        }
        return resp;
    }

    if log_query.follow {
        let buffer = match buf {
            Some(b) => b,
            None => log_registry.get_or_create(&registry_key).await,
        };
        let (snapshot, mut rx) = buffer.follow(&log_query);
        let (tx, body_rx) = mpsc::channel::<Bytes>(64);
        let timestamps = log_query.timestamps;
        tokio::spawn(async move {
            for line in snapshot {
                let mut out = line.into_bytes();
                out.push(b'\n');
                if tx.send(Bytes::from(out)).await.is_err() {
                    return;
                }
            }
            while let Ok(entry) = rx.recv().await {
                let mut out = entry.format_line(timestamps).into_bytes();
                out.push(b'\n');
                if tx.send(Bytes::from(out)).await.is_err() {
                    break;
                }
            }
        });
        let mut resp = Response::new(ShimBody::Stream(body_rx));
        *resp.status_mut() = StatusCode::OK;
        *resp.version_mut() = version;
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        return resp;
    }

    let body_text = truncate_log_bytes(
        match buf {
            Some(b) => {
                let lines = b.query(&log_query);
                if lines.is_empty() {
                    String::new()
                } else {
                    let mut s = lines.join("\n");
                    s.push('\n');
                    s
                }
            }
            None => String::new(),
        },
        limit_bytes,
    );

    let mut resp = Response::new(ShimBody::Full(Some(Bytes::from(body_text))));
    *resp.status_mut() = StatusCode::OK;
    *resp.version_mut() = version;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}
pub(crate) fn handle_pod_exec_or_attach(
    mut req: Request<Incoming>,
    store: &Arc<Store>,
    log_registry: &Arc<PodLogRegistry>,
    ns: &str,
    name: &str,
    is_attach: bool,
    version: Version,
) -> Response<ShimBody> {
    let pod_key = format!("k8s/v1/pods/{ns}/{name}");
    if store.get(pod_key.as_bytes()).is_none() {
        return json_err_response(
            StatusCode::NOT_FOUND,
            "NotFound",
            &format!("pods \"{name}\" not found"),
            version,
        );
    }
    let pod_node_name = resolve_pod_node_name(store, ns, name);

    if !is_websocket_upgrade(&req) {
        return json_err_response(
            StatusCode::BAD_REQUEST,
            "BadRequest",
            "Upgrade request required",
            version,
        );
    }

    let client_key = req
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let accept_key = websocket_accept_key(&client_key);
    let negotiated = negotiate_subprotocol(
        req.headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok()),
        EXEC_SUBPROTOCOLS,
    );

    let params = parse_query_multi(req.uri().query().unwrap_or(""));
    let mut command = Vec::new();
    let mut stdin = false;
    let mut stdout = true;
    let mut stderr = true;
    let mut container: Option<String> = None;
    for (k, v) in params {
        match k.as_str() {
            "command" => command.push(v),
            "stdin" => stdin = v == "true" || v == "1",
            "stdout" => stdout = v == "true" || v == "1",
            "stderr" => stderr = v == "true" || v == "1",
            "container" if !v.is_empty() => container = Some(v),
            _ => {}
        }
    }

    let exec_target = if is_attach {
        None
    } else {
        resolve_container_exec_target(store, ns, name, container.as_deref())
    };
    let on_upgrade = hyper::upgrade::on(&mut req);
    let logs = Arc::clone(log_registry);
    let store_owned = Arc::clone(store);
    let ns_owned = ns.to_string();
    let name_owned = name.to_string();

    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let mut ws = TokioIo::new(upgraded);
        if is_attach {
            run_attach_session(&mut ws, &logs, &ns_owned, &name_owned, container.as_deref()).await;
        } else {
            let send_v4_status =
                matches!(negotiated, Some("v4.channel.k8s.io" | "v5.channel.k8s.io"));
            if let Some(mut target) = exec_target {
                if let Some(detected_root) =
                    detect_oci_container_root(&target.container_id, target.root.as_deref())
                {
                    target.root = Some(detected_root);
                    run_exec_session(
                        &mut ws,
                        command,
                        Some(target),
                        stdin,
                        stdout,
                        stderr,
                        send_v4_status,
                    )
                    .await;
                } else if let Some(ref node_name) = pod_node_name {
                    run_remote_exec_session(
                        &mut ws,
                        &store_owned,
                        node_name,
                        &target,
                        Some((&ns_owned, &name_owned, container.as_deref())),
                        command,
                        stdin,
                        stdout,
                        stderr,
                        send_v4_status,
                    )
                    .await;
                } else {
                    run_exec_session(
                        &mut ws,
                        command,
                        Some(target),
                        stdin,
                        stdout,
                        stderr,
                        send_v4_status,
                    )
                    .await;
                }
            } else {
                run_exec_session(
                    &mut ws,
                    command,
                    None,
                    stdin,
                    stdout,
                    stderr,
                    send_v4_status,
                )
                .await;
            }
        }
    });

    let mut resp = Response::new(ShimBody::Full(None));
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *resp.version_mut() = version;
    resp.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(val) = HeaderValue::from_str(&accept_key) {
        resp.headers_mut().insert(SEC_WEBSOCKET_ACCEPT, val);
    }
    if let Some(proto) = negotiated {
        resp.headers_mut()
            .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(proto));
    }
    resp
}

fn normalize_k8s_exit_code(code: i32) -> i32 {
    if code >= 0 {
        code
    } else if code == -124 {
        124
    } else {
        code.unsigned_abs().clamp(1, 255) as i32
    }
}

static REMOTE_EXEC_SEQ: AtomicU64 = AtomicU64::new(1);

#[allow(clippy::too_many_arguments)]
async fn run_remote_exec_session<IO>(
    ws: &mut IO,
    store: &Store,
    node_name: &str,
    target: &OciExecTarget,
    pod_ref: Option<(&str, &str, Option<&str>)>,
    command: Vec<String>,
    stdin: bool,
    stdout: bool,
    stderr: bool,
    send_v4_status: bool,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if command.is_empty() {
        let status = json!({
            "metadata": {},
            "status": "Failure",
            "message": "command is required for exec",
            "reason": "BadRequest",
            "code": 400
        });
        let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, status.to_string().as_bytes()).await;
        let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
        return;
    }

    let seq = REMOTE_EXEC_SEQ.fetch_add(1, Ordering::Relaxed);
    let req_id = format!("{}-{seq}", std::process::id());
    let out_prefix = format!("{POD_EXEC_OUT_PREFIX}{req_id}/");
    let in_prefix = format!("{POD_EXEC_IN_PREFIX}{node_name}/{req_id}/");
    let req_key = format!("{POD_EXEC_REQ_PREFIX}{node_name}/{req_id}");

    // Subscribe BEFORE enqueuing so zero output chunks are missed.
    let mut out_watch = store.watch(out_prefix.as_bytes().to_vec());

    let wire_req = RemoteExecRequest {
        req_id: req_id.clone(),
        binary: target.binary.clone(),
        root: target.root.clone(),
        container_id: target.container_id.clone(),
        command,
        stdin,
        stdout,
        stderr,
        timeout_secs: 30,
        namespace: pod_ref.map(|(ns, _, _)| ns.to_string()),
        pod_name: pod_ref.map(|(_, pod, _)| pod.to_string()),
        container_name: pod_ref.and_then(|(_, _, c)| c.map(ToString::to_string)),
    };
    let Ok(req_bytes) = serde_json::to_vec(&wire_req) else {
        let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
        return;
    };
    if store.put(req_key.as_bytes().to_vec(), req_bytes).is_err() {
        let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
        return;
    }

    let mut exit_code = 0i32;
    let mut in_seq: u64 = 0;
    let mut ws_reader = WsFrameReader::new();
    let deadline = tokio::time::sleep(Duration::from_secs(35));
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            () = &mut deadline => {
                exit_code = 124;
                break;
            }
            ev = out_watch.recv() => {
                match ev {
                    Ok(event) if event.kind == WatchEventKind::Put => {
                        if let Some(val) = &event.value
                            && let Ok(chunk) = serde_json::from_slice::<RemoteExecOutputChunk>(val)
                        {
                            match chunk {
                                RemoteExecOutputChunk::Stdout { data_b64 } => {
                                    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&data_b64)
                                        && write_ws_channel_frame(ws, CHANNEL_STDOUT, &raw).await.is_err()
                                    {
                                        break;
                                    }
                                }
                                RemoteExecOutputChunk::Stderr { data_b64 } => {
                                    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&data_b64)
                                        && write_ws_channel_frame(ws, CHANNEL_STDERR, &raw).await.is_err()
                                    {
                                        break;
                                    }
                                }
                                RemoteExecOutputChunk::Exit { code } => {
                                    exit_code = code;
                                    break;
                                }
                                RemoteExecOutputChunk::Error { message } => {
                                    let status = json!({
                                        "metadata": {},
                                        "status": "Failure",
                                        "message": message,
                                        "reason": "InternalError",
                                        "code": 500
                                    });
                                    let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, status.to_string().as_bytes()).await;
                                    let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
                                    cleanup_remote_exec_keys(store, &req_key, &in_prefix, &out_prefix);
                                    return;
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            frame = ws_reader.read_frame(ws) => {
                match frame {
                    Ok(Some((WS_OP_CLOSE, _))) | Ok(None) | Err(_) => {
                        if stdin
                            && let Ok(eof_bytes) = serde_json::to_vec(&RemoteExecStdinChunk::Eof)
                        {
                            let k = format!("{in_prefix}{in_seq:08}");
                            let _ = store.put(k.into_bytes(), eof_bytes);
                        }
                        break;
                    }
                    Ok(Some((WS_OP_PING, payload))) => {
                        let _ = write_ws_frame(ws, WS_OP_PONG, &payload).await;
                    }
                    Ok(Some((WS_OP_BINARY | WS_OP_TEXT | WS_OP_CONTINUATION, payload))) => {
                        if stdin && let Some((&ch, data)) = payload.split_first() {
                            if ch == CHANNEL_STDIN {
                                let wire = RemoteExecStdinChunk::Data {
                                    data_b64: base64::engine::general_purpose::STANDARD.encode(data),
                                };
                                if let Ok(bytes) = serde_json::to_vec(&wire) {
                                    let k = format!("{in_prefix}{in_seq:08}");
                                    in_seq = in_seq.saturating_add(1);
                                    let _ = store.put(k.into_bytes(), bytes);
                                }
                            } else if ch == CHANNEL_CLOSE
                                && data.first() == Some(&CHANNEL_STDIN)
                                && let Ok(eof_bytes) = serde_json::to_vec(&RemoteExecStdinChunk::Eof)
                            {
                                let k = format!("{in_prefix}{in_seq:08}");
                                in_seq = in_seq.saturating_add(1);
                                let _ = store.put(k.into_bytes(), eof_bytes);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    cleanup_remote_exec_keys(store, &req_key, &in_prefix, &out_prefix);

    let normalized_exit = normalize_k8s_exit_code(exit_code);
    if send_v4_status {
        let status_json = if normalized_exit == 0 {
            json!({
                "metadata": {},
                "status": "Success"
            })
        } else {
            json!({
                "metadata": {},
                "status": "Failure",
                "message": format!("command terminated with exit code {normalized_exit}"),
                "reason": "NonZeroExitCode",
                "details": {
                    "causes": [{
                        "reason": "ExitCode",
                        "message": normalized_exit.to_string()
                    }]
                }
            })
        };
        let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, status_json.to_string().as_bytes()).await;
    } else if normalized_exit != 0 {
        let msg = format!("command terminated with exit code {normalized_exit}");
        let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, msg.as_bytes()).await;
    }
    let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
}

fn cleanup_remote_exec_keys(store: &Store, req_key: &str, in_prefix: &str, out_prefix: &str) {
    let _ = store.delete(req_key.as_bytes());
    for entry in store.list_prefix(in_prefix.as_bytes()) {
        let _ = store.delete(&entry.key);
    }
    for entry in store.list_prefix(out_prefix.as_bytes()) {
        let _ = store.delete(&entry.key);
    }
}

async fn run_exec_session<IO>(
    ws: &mut IO,
    command: Vec<String>,
    exec_target: Option<OciExecTarget>,
    stdin: bool,
    stdout: bool,
    stderr: bool,
    send_v4_status: bool,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if command.is_empty() {
        let status = json!({
            "metadata": {},
            "status": "Failure",
            "message": "command is required for exec",
            "reason": "BadRequest",
            "code": 400
        });
        let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, status.to_string().as_bytes()).await;
        let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
        return;
    }

    let effective_command = match exec_target {
        Some(ref target) => build_oci_exec_command(target, &command),
        None => command,
    };
    let mut req = ExecRequest::new(effective_command);
    req.stdin = stdin;
    req.stdout = stdout;
    req.stderr = stderr;
    req.timeout = Some(Duration::from_secs(30));

    let mut session = match PodExecSession::spawn(req) {
        Ok(s) => s,
        Err(e) => {
            let status = json!({
                "metadata": {},
                "status": "Failure",
                "message": e.to_string(),
                "reason": "InternalError",
                "code": 500
            });
            let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, status.to_string().as_bytes()).await;
            let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
            return;
        }
    };

    let mut child_stdin = session.take_stdin();
    let mut exit_code = 0i32;
    let mut ws_reader = WsFrameReader::new();

    loop {
        tokio::select! {
            chunk = session.next_chunk() => {
                match chunk {
                    Some(ExecOutputChunk::Stdout(b)) => {
                        if write_ws_channel_frame(ws, CHANNEL_STDOUT, &b).await.is_err() {
                            return;
                        }
                    }
                    Some(ExecOutputChunk::Stderr(b)) => {
                        if write_ws_channel_frame(ws, CHANNEL_STDERR, &b).await.is_err() {
                            return;
                        }
                    }
                    Some(ExecOutputChunk::Exit(code)) => {
                        exit_code = code;
                        break;
                    }
                    None => break,
                }
            }
            frame = ws_reader.read_frame(ws) => {
                match frame {
                    Ok(Some((WS_OP_CLOSE, _))) | Ok(None) | Err(_) => {
                        drop(child_stdin.take());
                        break;
                    }
                    Ok(Some((WS_OP_PING, payload))) => {
                        let _ = write_ws_frame(ws, WS_OP_PONG, &payload).await;
                    }
                    Ok(Some((WS_OP_BINARY | WS_OP_TEXT | WS_OP_CONTINUATION, payload))) => {
                        if let Some((&ch, data)) = payload.split_first() {
                            if ch == CHANNEL_STDIN {
                                if let Some(ref mut sin) = child_stdin {
                                    let _ = sin.write_all(data).await;
                                    let _ = sin.flush().await;
                                }
                            } else if ch == CHANNEL_CLOSE && data.first() == Some(&CHANNEL_STDIN) {
                                drop(child_stdin.take());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let normalized_exit = normalize_k8s_exit_code(exit_code);
    if send_v4_status {
        let status_json = if normalized_exit == 0 {
            json!({
                "metadata": {},
                "status": "Success"
            })
        } else {
            json!({
                "metadata": {},
                "status": "Failure",
                "message": format!("command terminated with exit code {normalized_exit}"),
                "reason": "NonZeroExitCode",
                "details": {
                    "causes": [{
                        "reason": "ExitCode",
                        "message": normalized_exit.to_string()
                    }]
                }
            })
        };
        let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, status_json.to_string().as_bytes()).await;
    } else if normalized_exit != 0 {
        let msg = format!("command terminated with exit code {normalized_exit}");
        let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, msg.as_bytes()).await;
    }
    let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
}

async fn run_attach_session<IO>(
    ws: &mut IO,
    log_registry: &Arc<PodLogRegistry>,
    ns: &str,
    name: &str,
    container: Option<&str>,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let key = match container {
        Some(c) if !c.is_empty() => format!("pods/{ns}/{name}/{c}"),
        _ => format!("pods/{ns}/{name}"),
    };
    let buf = log_registry.get_or_create(&key).await;
    let (snapshot, mut rx) = buf.follow(&LogQuery::default());
    for line in snapshot {
        let mut out = line.into_bytes();
        out.push(b'\n');
        if write_ws_channel_frame(ws, CHANNEL_STDOUT, &out)
            .await
            .is_err()
        {
            return;
        }
    }

    let mut ws_reader = WsFrameReader::new();
    loop {
        tokio::select! {
            entry = rx.recv() => {
                match entry {
                    Ok(e) => {
                        let ch = match e.stream {
                            LogStreamKind::Stdout => CHANNEL_STDOUT,
                            LogStreamKind::Stderr => CHANNEL_STDERR,
                        };
                        let mut out = e.line.into_bytes();
                        out.push(b'\n');
                        if write_ws_channel_frame(ws, ch, &out).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            frame = ws_reader.read_frame(ws) => {
                match frame {
                    Ok(Some((WS_OP_CLOSE, _))) | Ok(None) | Err(_) => break,
                    Ok(Some((WS_OP_PING, payload))) => {
                        let _ = write_ws_frame(ws, WS_OP_PONG, &payload).await;
                    }
                    Ok(Some((WS_OP_BINARY | WS_OP_TEXT, payload))) => {
                        if let Some((&ch, data)) = payload.split_first()
                            && ch == CHANNEL_CLOSE
                            && data.first() == Some(&CHANNEL_STDIN)
                        {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let status = json!({ "metadata": {}, "status": "Success" });
    let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, status.to_string().as_bytes()).await;
    let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
}

pub(crate) fn handle_pod_portforward(
    mut req: Request<Incoming>,
    store: &Store,
    ns: &str,
    name: &str,
    version: Version,
) -> Response<ShimBody> {
    let pod_key = format!("k8s/v1/pods/{ns}/{name}");
    let Some(entry) = store.get(pod_key.as_bytes()) else {
        return json_err_response(
            StatusCode::NOT_FOUND,
            "NotFound",
            &format!("pods \"{name}\" not found"),
            version,
        );
    };

    if !is_websocket_upgrade(&req) {
        return json_err_response(
            StatusCode::BAD_REQUEST,
            "BadRequest",
            "Upgrade request required",
            version,
        );
    }

    let pod_obj = serde_json::from_slice::<Value>(&entry.value).unwrap_or_else(|_| json!({}));
    let pod_ip = pod_obj
        .get("status")
        .and_then(|s| s.get("podIP"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<IpAddr>().ok())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

    let params = parse_query_multi(req.uri().query().unwrap_or(""));
    let mut ports: Vec<u16> = Vec::new();
    for (k, v) in params {
        if k == "ports" {
            for part in v.split(',') {
                if let Ok(p) = part.trim().parse::<u16>() {
                    ports.push(p);
                }
            }
        }
    }
    let target_port = ports.first().copied().unwrap_or(80);
    let target_addr = SocketAddr::new(pod_ip, target_port);

    let client_key = req
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let accept_key = websocket_accept_key(&client_key);
    let negotiated = negotiate_subprotocol(
        req.headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok()),
        PORTFORWARD_SUBPROTOCOLS,
    );

    let on_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let mut ws = TokioIo::new(upgraded);
        run_portforward_session(&mut ws, target_addr, target_port).await;
    });

    let mut resp = Response::new(ShimBody::Full(None));
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *resp.version_mut() = version;
    resp.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(val) = HeaderValue::from_str(&accept_key) {
        resp.headers_mut().insert(SEC_WEBSOCKET_ACCEPT, val);
    }
    if let Some(proto) = negotiated {
        resp.headers_mut()
            .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(proto));
    }
    resp
}

async fn run_portforward_session<IO>(ws: &mut IO, target_addr: SocketAddr, port: u16)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let port_le = port.to_le_bytes();
    // Announce data channel (0) and error channel (1) with 2-byte little-endian port headers.
    if write_ws_channel_frame(ws, 0, &port_le).await.is_err()
        || write_ws_channel_frame(ws, 1, &port_le).await.is_err()
    {
        return;
    }

    let primary_connect =
        tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target_addr)).await;
    let mut tcp = match primary_connect {
        Ok(Ok(s)) => s,
        primary_err => {
            let localhost_addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port);
            if target_addr != localhost_addr
                && let Ok(Ok(s)) =
                    tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(localhost_addr))
                        .await
            {
                s
            } else {
                let msg = match primary_err {
                    Ok(Err(e)) => format!("error forwarding port {port}: {e}"),
                    _ => format!("timed out connecting to {target_addr}"),
                };
                let _ = write_ws_channel_frame(ws, 1, msg.as_bytes()).await;
                let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
                return;
            }
        }
    };

    let mut tcp_buf = [0u8; 8192];
    let mut ws_reader = WsFrameReader::new();
    loop {
        tokio::select! {
            res = tcp.read(&mut tcp_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if write_ws_channel_frame(ws, 0, &tcp_buf[..n]).await.is_err() {
                            return;
                        }
                    }
                }
            }
            frame = ws_reader.read_frame(ws) => {
                match frame {
                    Ok(Some((WS_OP_CLOSE, _))) | Ok(None) | Err(_) => break,
                    Ok(Some((WS_OP_PING, payload))) => {
                        let _ = write_ws_frame(ws, WS_OP_PONG, &payload).await;
                    }
                    Ok(Some((WS_OP_BINARY | WS_OP_TEXT, payload))) => {
                        if let Some((&ch, data)) = payload.split_first() {
                            if ch == 0 {
                                if tcp.write_all(data).await.is_err() {
                                    break;
                                }
                            } else if ch == CHANNEL_CLOSE && data.first() == Some(&0) {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
}

fn percent_decode_proxy_name(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

async fn read_http_proxy_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    is_head: bool,
    timeout: Duration,
) -> Result<Vec<u8>, ()> {
    tokio::time::timeout(timeout, async {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 8192];
        let mut header_end: Option<usize> = None;
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut no_body = is_head;

        loop {
            let n = stream.read(&mut chunk).await.map_err(|_| ())?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let head_str = String::from_utf8_lossy(&buf[..pos]);
                let mut lines = head_str.split("\r\n");
                if let Some(status_line) = lines.next()
                    && let Some(code) = status_line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.parse::<u16>().ok())
                    && ((100..200).contains(&code) || code == 204 || code == 304)
                {
                    no_body = true;
                }
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let vt = v.trim();
                        if kl == "content-length" {
                            if let Ok(len) = vt.parse::<usize>() {
                                content_length = Some(len);
                            }
                        } else if kl == "transfer-encoding"
                            && vt.to_ascii_lowercase().contains("chunked")
                        {
                            is_chunked = true;
                        }
                    }
                }
            }
            if let Some(hend) = header_end {
                if no_body {
                    break;
                }
                if let Some(cl) = content_length {
                    if buf.len() >= hend + cl {
                        buf.truncate(hend + cl);
                        break;
                    }
                } else if is_chunked && decode_chunked_body(&buf[hend..]).is_some() {
                    break;
                }
            }
        }
        Ok(buf)
    })
    .await
    .map_err(|_| ())?
}

fn parse_proxy_name(raw_name: &str) -> (&str, &str, Option<&str>) {
    // Supports "name", "name:port", "name:portname", "http:name", "https:name",
    // "http:name:port", "https:name:portname"
    let parts: Vec<&str> = raw_name.split(':').collect();
    match parts.as_slice() {
        [name] => ("http", name, None),
        [a, b] => {
            if a.eq_ignore_ascii_case("http") || a.eq_ignore_ascii_case("https") {
                (a, b, None)
            } else {
                ("http", a, Some(*b).filter(|s| !s.is_empty()))
            }
        }
        [scheme, name, port_str] => (scheme, name, Some(*port_str).filter(|s| !s.is_empty())),
        _ => ("http", raw_name, None),
    }
}

fn match_service_port_entry<'a>(
    svc_obj: &'a Value,
    explicit_port: Option<&str>,
) -> Option<&'a Value> {
    let ports = svc_obj
        .get("spec")
        .and_then(|s| s.get("ports"))
        .and_then(Value::as_array)?;
    match explicit_port {
        Some(ep) => {
            if let Ok(num) = ep.parse::<u64>() {
                ports
                    .iter()
                    .find(|p| p.get("port").and_then(Value::as_u64) == Some(num))
            } else {
                ports
                    .iter()
                    .find(|p| p.get("name").and_then(Value::as_str) == Some(ep))
            }
        }
        None => ports.first(),
    }
}

fn resolve_service_proxy_target(
    store: &Store,
    ns: &str,
    svc_name: &str,
    explicit_port: Option<&str>,
) -> Result<SocketAddr, (StatusCode, &'static str, String)> {
    let svc_key = format!("k8s/v1/services/{ns}/{svc_name}");
    let Some(svc_entry) = store.get(svc_key.as_bytes()) else {
        return Err((
            StatusCode::NOT_FOUND,
            "NotFound",
            format!("services \"{svc_name}\" not found"),
        ));
    };
    let svc_obj = serde_json::from_slice::<Value>(&svc_entry.value).unwrap_or_else(|_| json!({}));

    let matched_svc_port = match_service_port_entry(&svc_obj, explicit_port);
    let desired_port_name: Option<&str> = matched_svc_port
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| explicit_port.filter(|ep| ep.parse::<u16>().is_err()));
    let desired_target_port_num: Option<u16> = matched_svc_port
        .and_then(|p| {
            p.get("targetPort")
                .and_then(Value::as_u64)
                .or_else(|| p.get("port").and_then(Value::as_u64))
        })
        .map(|p| p as u16)
        .or_else(|| explicit_port.and_then(|ep| ep.parse::<u16>().ok()));

    let pick_endpoint_port = |ports: &[Value]| -> Option<u16> {
        if let Some(pname) = desired_port_name {
            return ports
                .iter()
                .find(|p| p.get("name").and_then(Value::as_str) == Some(pname))
                .and_then(|p| p.get("port"))
                .and_then(Value::as_u64)
                .map(|p| p as u16);
        }
        if let Some(tnum) = desired_target_port_num {
            if let Some(found) = ports
                .iter()
                .find(|p| p.get("port").and_then(Value::as_u64) == Some(u64::from(tnum)))
                .and_then(|p| p.get("port"))
                .and_then(Value::as_u64)
            {
                return Some(found as u16);
            }
            if matched_svc_port.is_some() && ports.is_empty() {
                return Some(tnum);
            }
        }
        ports
            .first()
            .and_then(|p| p.get("port"))
            .and_then(Value::as_u64)
            .map(|p| p as u16)
            .or(desired_target_port_num)
    };

    // 1. Check Endpoints object
    let ep_key = format!("k8s/v1/endpoints/{ns}/{svc_name}");
    if let Some(ep_entry) = store.get(ep_key.as_bytes())
        && let Ok(ep_obj) = serde_json::from_slice::<Value>(&ep_entry.value)
        && let Some(subsets) = ep_obj.get("subsets").and_then(Value::as_array)
    {
        for subset in subsets {
            let ip = subset
                .get("addresses")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|a| a.get("ip"))
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<IpAddr>().ok());
            let port = subset
                .get("ports")
                .and_then(Value::as_array)
                .and_then(|arr| pick_endpoint_port(arr))
                .or(desired_target_port_num);
            if let (Some(ip), Some(port)) = (ip, port) {
                return Ok(SocketAddr::new(ip, port));
            }
        }
    }

    // 2. Check discovery.k8s.io/v1 EndpointSlice objects
    let slice_prefix = format!("k8s/discovery.k8s.io/v1/endpointslices/{ns}/");
    for entry in store.list_prefix(slice_prefix.as_bytes()) {
        let Ok(slice_obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let matches_svc = slice_obj
            .get("metadata")
            .and_then(|m| m.get("labels"))
            .and_then(|l| l.get("kubernetes.io/service-name"))
            .and_then(Value::as_str)
            == Some(svc_name);
        if !matches_svc {
            continue;
        }
        let port = slice_obj
            .get("ports")
            .and_then(Value::as_array)
            .and_then(|arr| pick_endpoint_port(arr))
            .or(desired_target_port_num);
        if let Some(endpoints) = slice_obj.get("endpoints").and_then(Value::as_array) {
            for ep in endpoints {
                let ready = ep
                    .get("conditions")
                    .and_then(|c| c.get("ready"))
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if !ready {
                    continue;
                }
                let ip = ep
                    .get("addresses")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<IpAddr>().ok());
                if let (Some(ip), Some(port)) = (ip, port) {
                    return Ok(SocketAddr::new(ip, port));
                }
            }
        }
    }

    // 3. Fallback: match Pods by Service.spec.selector
    if let Some(selector) = svc_obj
        .get("spec")
        .and_then(|s| s.get("selector"))
        .and_then(Value::as_object)
        && !selector.is_empty()
    {
        let target_port_name = matched_svc_port
            .and_then(|p| p.get("targetPort"))
            .and_then(Value::as_str);
        let pod_prefix = format!("k8s/v1/pods/{ns}/");
        for entry in store.list_prefix(pod_prefix.as_bytes()) {
            let Ok(pod_obj) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            let labels = pod_obj
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(Value::as_object);
            let matched = labels.is_some_and(|l| {
                selector
                    .iter()
                    .all(|(k, v)| l.get(k).and_then(Value::as_str) == v.as_str())
            });
            if !matched {
                continue;
            }
            if let Some(ip) = pod_obj
                .get("status")
                .and_then(|s| s.get("podIP"))
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<IpAddr>().ok())
            {
                let target_port = target_port_name
                    .and_then(|tp| resolve_pod_named_port(&pod_obj, tp))
                    .or(desired_target_port_num)
                    .unwrap_or(80);
                return Ok(SocketAddr::new(ip, target_port));
            }
        }
    }

    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "ServiceUnavailable",
        format!("no endpoints available for service \"{svc_name}\" in namespace \"{ns}\""),
    ))
}

fn resolve_pod_named_port(pod_obj: &Value, port_name: &str) -> Option<u16> {
    let containers = pod_obj
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)?;
    for c in containers {
        if let Some(ports) = c.get("ports").and_then(Value::as_array) {
            for p in ports {
                if p.get("name").and_then(Value::as_str) == Some(port_name)
                    && let Some(cp) = p.get("containerPort").and_then(Value::as_u64)
                {
                    return Some(cp as u16);
                }
            }
        }
    }
    None
}

fn resolve_pod_proxy_target(
    store: &Store,
    ns: &str,
    pod_name: &str,
    explicit_port: Option<&str>,
) -> Result<SocketAddr, (StatusCode, &'static str, String)> {
    let pod_key = format!("k8s/v1/pods/{ns}/{pod_name}");
    let Some(entry) = store.get(pod_key.as_bytes()) else {
        return Err((
            StatusCode::NOT_FOUND,
            "NotFound",
            format!("pods \"{pod_name}\" not found"),
        ));
    };
    let pod_obj = serde_json::from_slice::<Value>(&entry.value).unwrap_or_else(|_| json!({}));
    let Some(ip) = pod_obj
        .get("status")
        .and_then(|s| s.get("podIP"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<IpAddr>().ok())
    else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            format!("pod \"{pod_name}\" has no assigned podIP"),
        ));
    };
    let port = explicit_port
        .and_then(|ep| {
            ep.parse::<u16>()
                .ok()
                .or_else(|| resolve_pod_named_port(&pod_obj, ep))
        })
        .or_else(|| {
            pod_obj
                .get("spec")
                .and_then(|s| s.get("containers"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("ports"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|p| p.get("containerPort"))
                .and_then(Value::as_u64)
                .map(|p| p as u16)
        })
        .unwrap_or(80);
    Ok(SocketAddr::new(ip, port))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_resource_proxy(
    store: &Store,
    plural: &str,
    ns: &str,
    raw_name: &str,
    subpath: Option<&str>,
    raw_query: Option<&str>,
    method: &Method,
    content_type: Option<&str>,
    body: &[u8],
    version: Version,
) -> Response<ShimBody> {
    let decoded_name = percent_decode_proxy_name(raw_name);
    let (scheme, name, explicit_port) = parse_proxy_name(&decoded_name);
    let target = match plural {
        "services" => resolve_service_proxy_target(store, ns, name, explicit_port),
        "pods" => resolve_pod_proxy_target(store, ns, name, explicit_port),
        _ => Err((
            StatusCode::NOT_FOUND,
            "NotFound",
            format!("proxy subresource not supported for {plural}"),
        )),
    };

    let target_addr = match target {
        Ok(addr) => addr,
        Err((status, reason, msg)) => return json_err_response(status, reason, &msg, version),
    };

    let mut path_and_query = match subpath {
        Some(p) if !p.is_empty() => format!("/{p}"),
        _ => "/".to_string(),
    };
    if let Some(q) = raw_query
        && !q.is_empty()
    {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let tcp =
        match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target_addr)).await {
            Ok(Ok(s)) => s,
            _ => {
                return json_err_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ServiceUnavailable",
                    &format!("failed to connect to proxy target {target_addr}"),
                    version,
                );
            }
        };

    let ct_header = content_type
        .map(|ct| format!("Content-Type: {ct}\r\n"))
        .unwrap_or_default();
    let req_head = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {target_addr}\r\n{ct_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    let raw_resp = if scheme.eq_ignore_ascii_case("https") {
        let tls_cfg = insecure_proxy_tls_config();
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let server_name = rustls::pki_types::ServerName::from(target_addr.ip());
        let mut tls_stream =
            match tokio::time::timeout(Duration::from_secs(3), connector.connect(server_name, tcp))
                .await
            {
                Ok(Ok(s)) => s,
                _ => {
                    return json_err_response(
                        StatusCode::BAD_GATEWAY,
                        "BadGateway",
                        &format!("TLS handshake failed for proxy target {target_addr}"),
                        version,
                    );
                }
            };
        if tls_stream.write_all(req_head.as_bytes()).await.is_err()
            || (!body.is_empty() && tls_stream.write_all(body).await.is_err())
        {
            return json_err_response(
                StatusCode::BAD_GATEWAY,
                "BadGateway",
                "failed to send request to proxy target",
                version,
            );
        }
        match read_http_proxy_response(
            &mut tls_stream,
            *method == Method::HEAD,
            Duration::from_secs(30),
        )
        .await
        {
            Ok(buf) => buf,
            Err(()) => {
                return json_err_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Timeout",
                    "proxy target timed out",
                    version,
                );
            }
        }
    } else {
        let mut stream = tcp;
        if stream.write_all(req_head.as_bytes()).await.is_err()
            || (!body.is_empty() && stream.write_all(body).await.is_err())
        {
            return json_err_response(
                StatusCode::BAD_GATEWAY,
                "BadGateway",
                "failed to send request to proxy target",
                version,
            );
        }
        match read_http_proxy_response(
            &mut stream,
            *method == Method::HEAD,
            Duration::from_secs(30),
        )
        .await
        {
            Ok(buf) => buf,
            Err(()) => {
                return json_err_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Timeout",
                    "proxy target timed out",
                    version,
                );
            }
        }
    };

    let Some(split_pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return json_err_response(
            StatusCode::BAD_GATEWAY,
            "BadGateway",
            "malformed HTTP response from proxy target",
            version,
        );
    };
    let head_str = String::from_utf8_lossy(&raw_resp[..split_pos]);
    let raw_body = &raw_resp[split_pos + 4..];

    let mut lines = head_str.split("\r\n");
    let status_code = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .and_then(|c| StatusCode::from_u16(c).ok())
        .unwrap_or(StatusCode::OK);

    let mut is_chunked = false;
    let mut forwarded_headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let val_trimmed = v.trim();
            if k_lower == "transfer-encoding" {
                if val_trimmed.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
                continue;
            }
            if (matches!(
                k_lower.as_str(),
                "content-type"
                    | "location"
                    | "set-cookie"
                    | "cache-control"
                    | "vary"
                    | "www-authenticate"
            ) || k_lower.starts_with("x-"))
                && let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.trim().as_bytes()),
                    HeaderValue::from_str(val_trimmed),
                )
            {
                forwarded_headers.push((hn, hv));
            }
        }
    }

    let resp_body = if is_chunked {
        match decode_chunked_body(raw_body) {
            Some(decoded) => Bytes::from(decoded),
            None => Bytes::copy_from_slice(raw_body),
        }
    } else {
        Bytes::copy_from_slice(raw_body)
    };

    let mut resp = Response::new(ShimBody::Full(Some(resp_body)));
    *resp.status_mut() = status_code;
    *resp.version_mut() = version;
    for (hn, hv) in forwarded_headers {
        resp.headers_mut().append(hn, hv);
    }
    resp
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body (RFC 9112 Section 7.1).
fn decode_chunked_body(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    loop {
        let crlf = input.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&input[..crlf]).ok()?;
        let hex_part = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).ok()?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            return Some(out);
        }
        if input.len() < chunk_len + 2 {
            return None;
        }
        out.extend_from_slice(&input[..chunk_len]);
        if &input[chunk_len..chunk_len + 2] != b"\r\n" {
            return None;
        }
        input = &input[chunk_len + 2..];
    }
}

#[derive(Debug)]
struct InsecureProxyCertVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureProxyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn insecure_proxy_tls_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureProxyCertVerifier))
        .with_no_client_auth();
    Arc::new(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_chunked_body_decodes_multi_chunk_json_and_extensions() {
        let raw = b"10;ext=1\r\n{\"status\":\"ok\", \r\n7\r\n\"n\":42}\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(raw).expect("valid chunked body");
        let parsed: Value = serde_json::from_slice(&decoded).expect("clean JSON after unchunking");
        assert_eq!(parsed["status"], "ok");
        assert_eq!(parsed["n"], 42);
    }

    #[test]
    fn rfc6455_websocket_accept_key_matches_spec_vector() {
        assert_eq!(
            websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn subprotocol_negotiation_prefers_v5_channel() {
        assert_eq!(
            negotiate_subprotocol(
                Some("v4.channel.k8s.io, v5.channel.k8s.io"),
                EXEC_SUBPROTOCOLS
            ),
            Some("v5.channel.k8s.io")
        );
        assert_eq!(
            negotiate_subprotocol(Some("v4.channel.k8s.io"), EXEC_SUBPROTOCOLS),
            Some("v4.channel.k8s.io")
        );
        assert_eq!(
            negotiate_subprotocol(Some("unknown"), EXEC_SUBPROTOCOLS),
            None
        );
    }

    #[test]
    fn parse_proxy_name_handles_scheme_and_port() {
        assert_eq!(parse_proxy_name("my-svc"), ("http", "my-svc", None));
        assert_eq!(
            parse_proxy_name("my-svc:8080"),
            ("http", "my-svc", Some("8080"))
        );
        assert_eq!(
            parse_proxy_name("my-svc:portname1"),
            ("http", "my-svc", Some("portname1"))
        );
        assert_eq!(
            parse_proxy_name("http:my-svc:9000"),
            ("http", "my-svc", Some("9000"))
        );
        assert_eq!(
            parse_proxy_name("http:my-svc:portname1"),
            ("http", "my-svc", Some("portname1"))
        );
        assert_eq!(parse_proxy_name("https:my-svc"), ("https", "my-svc", None));
    }
}

#[cfg(test)]
mod exec_tests {
    use super::*;

    #[test]
    fn resolves_multi_container_oci_exec_target_by_name_and_default() {
        let dir = std::env::temp_dir().join(format!("tachyk-exec-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap();
        let statuses = json!([
            {
                "name": "conformance-container",
                "image": "registry.k8s.io/conformance:v1.38.0",
                "state": "terminated",
                "ready": false,
                "started": false,
                "oci_binary": "/usr/bin/crun",
                "oci_container_id": "tachyk-conformance-1-1"
            },
            {
                "name": "output-container",
                "image": "registry.k8s.io/e2e-test-images/busybox:1.37.0-1",
                "state": "running",
                "ready": true,
                "started": true,
                "oci_binary": "/usr/bin/crun",
                "oci_container_id": "tachyk-output-1-2",
                "oci_root": "/run/crun-custom"
            }
        ]);
        store
            .put(
                crate::pod_bridge::pod_containers_key("conformance", "e2e-conformance-test")
                    .into_bytes(),
                serde_json::to_vec(&statuses).unwrap(),
            )
            .unwrap();

        // Explicit container=output-container resolves its live OCI target.
        let out = resolve_container_exec_target(
            &store,
            "conformance",
            "e2e-conformance-test",
            Some("output-container"),
        )
        .expect("output-container must resolve");
        assert_eq!(out.binary, "/usr/bin/crun");
        assert_eq!(out.container_id, "tachyk-output-1-2");
        assert_eq!(out.root.as_deref(), Some("/run/crun-custom"));

        // Terminated container returns None so exec does not target a dead container.
        assert!(
            resolve_container_exec_target(
                &store,
                "conformance",
                "e2e-conformance-test",
                Some("conformance-container"),
            )
            .is_none()
        );

        // Missing container name returns None.
        assert!(
            resolve_container_exec_target(
                &store,
                "conformance",
                "e2e-conformance-test",
                Some("nonexistent"),
            )
            .is_none()
        );

        // Synthetic pod without pod_containers record returns None (safe fallback).
        assert!(resolve_container_exec_target(&store, "default", "synthetic-pod", None).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn remote_exec_relay_streams_stdout_stderr_stdin_and_exit_code() {
        let dir = std::env::temp_dir().join(format!(
            "tachyk-remote-exec-test-{}",
            REMOTE_EXEC_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap());

        // Simulated remote worker agent watching pod_exec_req/node-2/
        let store_agent = Arc::clone(&store);
        let mut req_watch = store_agent.watch(b"pod_exec_req/node-2/".to_vec());
        let agent_task = tokio::spawn(async move {
            let ev = req_watch.recv().await.unwrap();
            let req: RemoteExecRequest =
                serde_json::from_slice(ev.value.as_ref().unwrap()).unwrap();
            assert_eq!(req.container_id, "remote-cid-42");
            assert_eq!(req.command, vec!["cat"]);
            assert!(req.stdin);

            // Wait for stdin data + eof
            let in_prefix = format!("{POD_EXEC_IN_PREFIX}node-2/{}/", req.req_id);
            let mut in_watch = store_agent.watch(in_prefix.as_bytes().to_vec());
            let mut received = Vec::new();
            loop {
                for entry in store_agent.list_prefix(in_prefix.as_bytes()) {
                    if let Ok(RemoteExecStdinChunk::Data { data_b64 }) =
                        serde_json::from_slice(&entry.value)
                    {
                        received = base64::engine::general_purpose::STANDARD
                            .decode(data_b64)
                            .unwrap();
                    }
                    if matches!(
                        serde_json::from_slice(&entry.value),
                        Ok(RemoteExecStdinChunk::Eof)
                    ) {
                        let out_prefix = format!("{POD_EXEC_OUT_PREFIX}{}/", req.req_id);
                        let stdout_wire = serde_json::to_vec(&RemoteExecOutputChunk::Stdout {
                            data_b64: base64::engine::general_purpose::STANDARD.encode(&received),
                        })
                        .unwrap();
                        store_agent
                            .put(format!("{out_prefix}00000000").into_bytes(), stdout_wire)
                            .unwrap();
                        let exit_wire =
                            serde_json::to_vec(&RemoteExecOutputChunk::Exit { code: 0 }).unwrap();
                        store_agent
                            .put(format!("{out_prefix}00000001").into_bytes(), exit_wire)
                            .unwrap();
                        return;
                    }
                }
                let _ = in_watch.recv().await;
            }
        });

        let (mut client_ws, mut server_ws) = tokio::io::duplex(4096);
        let target = OciExecTarget {
            binary: "/usr/bin/crun".to_string(),
            container_id: "remote-cid-42".to_string(),
            root: None,
        };
        let store_srv = Arc::clone(&store);
        let srv_task = tokio::spawn(async move {
            run_remote_exec_session(
                &mut server_ws,
                &store_srv,
                "node-2",
                &target,
                None,
                vec!["cat".to_string()],
                true,
                true,
                true,
                true,
            )
            .await;
        });

        // Client sends stdin + v5 CHANNEL_CLOSE(0)
        write_ws_channel_frame(
            &mut client_ws,
            CHANNEL_STDIN,
            b"hello-node2
",
        )
        .await
        .unwrap();
        write_ws_channel_frame(&mut client_ws, CHANNEL_CLOSE, &[CHANNEL_STDIN])
            .await
            .unwrap();

        let mut got_stdout = Vec::new();
        let mut got_status = String::new();
        while let Ok(Some((op, payload))) = read_ws_frame(&mut client_ws).await {
            if op == WS_OP_CLOSE {
                break;
            }
            if let Some((&ch, data)) = payload.split_first() {
                if ch == CHANNEL_STDOUT {
                    got_stdout.extend_from_slice(data);
                } else if ch == CHANNEL_ERROR {
                    got_status = String::from_utf8_lossy(data).into_owned();
                }
            }
        }
        srv_task.await.unwrap();
        agent_task.await.unwrap();

        assert_eq!(
            got_stdout,
            b"hello-node2
"
        );
        let parsed: Value = serde_json::from_str(&got_status).unwrap();
        assert_eq!(parsed["status"], "Success");
        assert!(store.list_prefix(POD_EXEC_REQ_PREFIX.as_bytes()).is_empty());
        assert!(store.list_prefix(POD_EXEC_OUT_PREFIX.as_bytes()).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_crun_exec_argv_with_and_without_custom_root() {
        let cmd = vec!["cat".to_string(), "/tmp/results/e2e.log".to_string()];

        let default_root = OciExecTarget {
            binary: "/usr/bin/crun".to_string(),
            container_id: "tachyk-output-container-42-2".to_string(),
            root: None,
        };
        assert_eq!(
            build_oci_exec_command(&default_root, &cmd),
            vec![
                "/usr/bin/crun",
                "exec",
                "tachyk-output-container-42-2",
                "cat",
                "/tmp/results/e2e.log",
            ]
        );

        let custom_root = OciExecTarget {
            binary: "/usr/bin/crun".to_string(),
            container_id: "tachyk-output-container-42-2".to_string(),
            root: Some("/var/run/tachyk-crun".to_string()),
        };
        assert_eq!(
            build_oci_exec_command(&custom_root, &cmd),
            vec![
                "/usr/bin/crun",
                "--root",
                "/var/run/tachyk-crun",
                "exec",
                "tachyk-output-container-42-2",
                "cat",
                "/tmp/results/e2e.log",
            ]
        );
    }
    #[test]
    fn normalize_k8s_exit_code_maps_negative_codes_to_positive_posix_values() {
        assert_eq!(normalize_k8s_exit_code(0), 0);
        assert_eq!(normalize_k8s_exit_code(1), 1);
        assert_eq!(normalize_k8s_exit_code(137), 137);
        assert_eq!(normalize_k8s_exit_code(-124), 124);
        assert_eq!(normalize_k8s_exit_code(-1), 1);
        assert_eq!(normalize_k8s_exit_code(-999), 255);
    }

    #[tokio::test]
    async fn exec_v1_omits_status_frame_on_exit_zero_while_v4_sends_it() {
        let (mut client_v1, mut server_v1) = tokio::io::duplex(4096);
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf polo".to_string(),
        ];
        let srv = tokio::spawn(async move {
            run_exec_session(&mut server_v1, cmd, None, false, true, true, false).await;
        });
        let mut frames_v1 = Vec::new();
        while let Ok(Some((op, payload))) = read_ws_frame(&mut client_v1).await {
            if op == WS_OP_CLOSE {
                break;
            }
            frames_v1.push(payload);
        }
        let _ = srv.await;
        assert!(!frames_v1.is_empty(), "expected stdout frame on v1");
        assert!(
            frames_v1.iter().all(|f| f.first() == Some(&CHANNEL_STDOUT)),
            "v1 exec must not emit CHANNEL_ERROR on exit 0: {:?}",
            frames_v1
        );

        let (mut client_v4, mut server_v4) = tokio::io::duplex(4096);
        let cmd4 = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf polo".to_string(),
        ];
        let srv4 = tokio::spawn(async move {
            run_exec_session(&mut server_v4, cmd4, None, false, true, true, true).await;
        });
        let mut frames_v4 = Vec::new();
        while let Ok(Some((op, payload))) = read_ws_frame(&mut client_v4).await {
            if op == WS_OP_CLOSE {
                break;
            }
            frames_v4.push(payload);
        }
        let _ = srv4.await;
        assert!(
            frames_v4.iter().any(|f| f.first() == Some(&CHANNEL_ERROR)),
            "v4 exec must emit CHANNEL_ERROR status frame on exit 0"
        );
    }

    #[test]
    fn ephemeral_container_log_and_exec_target_resolve_from_ephemeral_statuses() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "target-pod", "namespace": "default" },
            "spec": {
                "containers": [{ "name": "main", "image": "busybox" }],
                "ephemeralContainers": [{
                    "name": "debugger",
                    "image": "busybox",
                    "command": ["sh", "-c", "echo polo"]
                }]
            }
        });
        crate::pod_bridge::sync_ephemeral_container_specs(
            &store,
            "default",
            "target-pod",
            &pod,
            6443,
        );
        let specs_key = crate::pod_bridge::pod_ephemeral_specs_key("default", "target-pod");
        let raw_specs = store
            .get(specs_key.as_bytes())
            .expect("ephemeral specs stored");
        let specs: Value = serde_json::from_slice(&raw_specs.value).unwrap();
        assert_eq!(specs[0]["name"], "debugger");
        assert_eq!(specs[0]["command"][2], "echo polo");

        let eph_statuses = json!([{
            "name": "debugger",
            "image": "busybox",
            "state": "running",
            "ready": true,
            "started": true,
            "log_path": "/tmp/debugger.log",
            "oci_binary": "/usr/bin/crun",
            "oci_container_id": "tachyk-eph-debugger"
        }]);
        store
            .put(
                crate::pod_bridge::pod_ephemeral_statuses_key("default", "target-pod").into_bytes(),
                serde_json::to_vec(&eph_statuses).unwrap(),
            )
            .unwrap();

        let (lp, terminated) =
            resolve_container_log_info(&store, "default", "target-pod", Some("debugger"))
                .expect("ephemeral log info");
        assert_eq!(lp, "/tmp/debugger.log");
        assert!(!terminated);

        let target =
            resolve_container_exec_target(&store, "default", "target-pod", Some("debugger"))
                .expect("ephemeral exec target");
        assert_eq!(target.container_id, "tachyk-eph-debugger");
    }

    #[test]
    fn format_file_log_bytes_prepends_rfc3339_timestamps_when_requested() {
        let raw = "I1224 10:40:12.610206 1 logs_generator.go:76] line 1\nI1224 10:40:13.000000 1 logs_generator.go:76] line 2\n";
        let plain = format_file_log_bytes(raw, Some(1), None, None, false);
        assert!(plain.starts_with("I1224 10:40:13"));

        let stamped = format_file_log_bytes(raw, Some(1), None, None, true);
        let first_tok = stamped.split_whitespace().next().unwrap();
        assert!(
            has_rfc3339_prefix(first_tok),
            "expected RFC3339 prefix, got: {stamped}"
        );
        assert!(
            first_tok.ends_with('Z'),
            "expected UTC Z suffix, got: {first_tok}"
        );
        assert!(stamped.contains("line 2\n"));

        // Already-timestamped lines must not be double-prefixed
        let already = "2026-12-24T10:40:12.123456789Z hello world\n";
        assert_eq!(
            format_file_log_bytes(already, None, None, None, true),
            already
        );
    }

    #[test]
    fn is_oci_container_local_detects_existing_vs_missing_root() {
        use tachyk_agent::streams::is_oci_container_local;
        let dir = tempfile::tempdir().unwrap();
        let cid = "tachyk-test-container-99";
        let target = OciExecTarget {
            binary: "/usr/bin/crun".to_string(),
            container_id: cid.to_string(),
            root: Some(dir.path().to_string_lossy().into_owned()),
        };
        let root = target.root.as_deref();
        assert!(!is_oci_container_local(&target.container_id, root));
        std::fs::create_dir_all(dir.path().join(cid)).unwrap();
        std::fs::write(dir.path().join(cid).join("status"), b"{}").unwrap();
        assert!(is_oci_container_local(&target.container_id, root));
    }

    #[tokio::test]
    async fn remote_exec_relay_streams_stdout_stderr_and_v4_status() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let target = OciExecTarget {
            binary: "/usr/bin/crun".to_string(),
            container_id: "tachyk-remote-2273-1".to_string(),
            root: None,
        };

        // Simulated remote worker agent watching pod_exec_req/worker-2/
        let agent_store = Arc::clone(&store);
        let mut req_watch = agent_store.watch(b"pod_exec_req/worker-2/".to_vec());
        let agent_task = tokio::spawn(async move {
            loop {
                let ev = req_watch.recv().await.unwrap();
                if ev.kind == WatchEventKind::Put
                    && let Some(val) = ev.value
                    && let Ok(req) = serde_json::from_slice::<RemoteExecRequest>(&val)
                {
                    assert_eq!(req.container_id, "tachyk-remote-2273-1");
                    assert!(!req.stdin);
                    let out_prefix = format!("{POD_EXEC_OUT_PREFIX}{}/", req.req_id);
                    for (idx, chunk) in [
                        RemoteExecOutputChunk::Stdout {
                            data_b64: base64::engine::general_purpose::STANDARD
                                .encode(b"remote-ok\n"),
                        },
                        RemoteExecOutputChunk::Stderr {
                            data_b64: base64::engine::general_purpose::STANDARD
                                .encode(b"warn-line\n"),
                        },
                        RemoteExecOutputChunk::Exit { code: 0 },
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        agent_store
                            .put(
                                format!("{out_prefix}{idx:08}").into_bytes(),
                                serde_json::to_vec(&chunk).unwrap(),
                            )
                            .unwrap();
                    }
                    break;
                }
            }
        });

        let (mut server_io, mut client_io) = tokio::io::duplex(16 * 1024);
        let srv_store = Arc::clone(&store);
        let srv_task = tokio::spawn(async move {
            run_remote_exec_session(
                &mut server_io,
                &srv_store,
                "worker-2",
                &target,
                None,
                vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "echo ok".to_string(),
                ],
                false,
                true,
                true,
                true,
            )
            .await;
        });

        let mut got_stdout = Vec::new();
        let mut got_stderr = Vec::new();
        let mut got_status = String::new();
        while let Ok(Some((op, payload))) = read_ws_frame(&mut client_io).await {
            if op == WS_OP_CLOSE {
                break;
            }
            if let Some((&ch, data)) = payload.split_first() {
                match ch {
                    CHANNEL_STDOUT => got_stdout.extend_from_slice(data),
                    CHANNEL_STDERR => got_stderr.extend_from_slice(data),
                    CHANNEL_ERROR => got_status = String::from_utf8_lossy(data).into_owned(),
                    _ => {}
                }
            }
        }

        srv_task.await.unwrap();
        agent_task.await.unwrap();
        assert_eq!(got_stdout, b"remote-ok\n");
        assert_eq!(got_stderr, b"warn-line\n");
        let st: Value = serde_json::from_str(&got_status).unwrap();
        assert_eq!(st["status"], "Success");
        assert!(store.list_prefix(POD_EXEC_REQ_PREFIX.as_bytes()).is_empty());
        assert!(store.list_prefix(POD_EXEC_OUT_PREFIX.as_bytes()).is_empty());
        assert!(store.list_prefix(POD_EXEC_IN_PREFIX.as_bytes()).is_empty());
    }

    #[test]
    fn file_logs_filter_by_since_time_and_since_seconds_for_klog_and_rfc3339() {
        let (year, _) = current_utc_year_month();
        let mut raw = String::new();
        for i in 0..25u32 {
            let sec = 18 + (i * 200) / 1000;
            let usec = ((i * 200) % 1000) * 1000;
            raw.push_str(&format!(
                "I1224 14:57:{sec:02}.{usec:06}       1 logs_generator.go:76] {i} GET /api/v1/pods 200\n"
            ));
        }
        let older_cutoff =
            parse_rfc3339_to_epoch_ns(&format!("{year:04}-12-24T14:57:18.000000Z")).unwrap();
        let recent_cutoff =
            parse_rfc3339_to_epoch_ns(&format!("{year:04}-12-24T14:57:21.000000Z")).unwrap();
        let older = format_file_log_bytes(&raw, None, Some(older_cutoff), None, false);
        let recent = format_file_log_bytes(&raw, None, Some(recent_cutoff), None, false);
        assert_eq!(older.lines().count(), 25);
        assert_eq!(recent.lines().count(), 10);
        assert!(recent.lines().count() < older.lines().count());

        // Verify RFC3339-prefixed lines also filter accurately.
        let rfc_raw = "2026-12-24T14:57:18.100000000Z line0\n2026-12-24T14:57:20.500000000Z line1\n2026-12-24T14:57:22.900000000Z line2\n";
        let mid = parse_rfc3339_to_epoch_ns("2026-12-24T14:57:20.000000000Z").unwrap();
        let filtered = format_file_log_bytes(rfc_raw, None, Some(mid), None, false);
        let lines: Vec<&str> = filtered.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with("line1"));
        assert!(lines[1].ends_with("line2"));
    }

    #[tokio::test]
    async fn exec_v5_stdin_close_and_exit_code_three_over_coalesced_frames() {
        let (mut client_io, mut server_io) = tokio::io::duplex(4096);
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "cat; echo stdin closed; exit 3".to_string(),
        ];
        let srv_task = tokio::spawn(async move {
            run_exec_session(&mut server_io, cmd, None, true, true, true, true).await;
        });

        // Write coalesced CHANNEL_STDIN + CHANNEL_CLOSE frames in a single burst.
        let mut stdin_frame = Vec::new();
        write_ws_channel_frame(&mut stdin_frame, CHANNEL_STDIN, b"abcd1234")
            .await
            .unwrap();
        write_ws_channel_frame(&mut stdin_frame, CHANNEL_CLOSE, &[CHANNEL_STDIN])
            .await
            .unwrap();
        client_io.write_all(&stdin_frame).await.unwrap();
        client_io.flush().await.unwrap();

        let mut got_stdout = Vec::new();
        let mut got_status = String::new();
        while let Ok(Some((op, payload))) = read_ws_frame(&mut client_io).await {
            if op == WS_OP_CLOSE {
                break;
            }
            if let Some((&ch, data)) = payload.split_first() {
                match ch {
                    CHANNEL_STDOUT => got_stdout.extend_from_slice(data),
                    CHANNEL_ERROR => got_status = String::from_utf8_lossy(data).into_owned(),
                    _ => {}
                }
            }
        }
        srv_task.await.unwrap();

        let stdout_str = String::from_utf8_lossy(&got_stdout);
        assert!(
            stdout_str.contains("abcd1234"),
            "stdout missing stdin: {stdout_str}"
        );
        assert!(
            stdout_str.contains("stdin closed"),
            "stdout missing close echo: {stdout_str}"
        );
        let st: Value = serde_json::from_str(&got_status).unwrap();
        assert_eq!(st["status"], "Failure");
        assert_eq!(st["reason"], "NonZeroExitCode");
        assert_eq!(st["details"]["causes"][0]["reason"], "ExitCode");
        assert_eq!(st["details"]["causes"][0]["message"], "3");

        assert_eq!(
            negotiate_subprotocol(
                Some("SPDY/3.1+portforward.k8s.io, v5.channel.k8s.io"),
                PORTFORWARD_SUBPROTOCOLS,
            ),
            Some("SPDY/3.1+portforward.k8s.io")
        );
    }

    #[test]
    fn percent_decode_proxy_name_handles_encoded_colon() {
        let decoded = percent_decode_proxy_name("update-demo-nautilus-hsm8z%3A80");
        assert_eq!(
            parse_proxy_name(&decoded),
            ("http", "update-demo-nautilus-hsm8z", Some("80"))
        );
    }

    #[tokio::test]
    async fn read_http_proxy_response_stops_at_content_length_without_eof() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let payload =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello";
        server.write_all(payload).await.unwrap();
        let resp = read_http_proxy_response(&mut client, false, Duration::from_secs(2))
            .await
            .expect("should finish immediately at Content-Length");
        assert_eq!(resp, payload);
        drop(server);
    }

    #[test]
    fn format_file_log_bytes_filters_by_since_time() {
        let raw = "2026-12-24T10:00:00.000000000Z line1\n2026-12-24T10:00:05.000000000Z line2\n2026-12-24T10:00:10.000000000Z line3\n";
        let cutoff = parse_rfc3339_to_epoch_ns("2026-12-24T10:00:05Z").unwrap();
        let out = format_file_log_bytes(raw, None, Some(cutoff), None, false);
        assert_eq!(
            out,
            "2026-12-24T10:00:05.000000000Z line2\n2026-12-24T10:00:10.000000000Z line3\n"
        );
    }
}
