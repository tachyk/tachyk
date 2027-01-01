use crate::spdy::{FLAG_FIN as SPDY_FLAG_FIN, SpdyFrame, SpdyFramer};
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
    ExecOutputChunk, ExecRequest, LogQuery, LogStreamKind, POD_ATTACH_IN_PREFIX,
    POD_ATTACH_OUT_PREFIX, POD_ATTACH_REQ_PREFIX, POD_EXEC_IN_PREFIX, POD_EXEC_OUT_PREFIX,
    POD_EXEC_REQ_PREFIX, POD_PF_IN_PREFIX, POD_PF_OUT_PREFIX, POD_PF_REQ_PREFIX, PodExecSession,
    PodLogRegistry, RemoteAttachOutputChunk, RemoteAttachRequest, RemoteExecOutputChunk,
    RemoteExecRequest, RemoteExecStdinChunk, RemotePortForwardChunk, RemotePortForwardRequest,
    connect_in_pod_netns, detect_oci_container_root,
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

fn utc_year(epoch_ns: u128) -> i64 {
    let total_secs = (epoch_ns / 1_000_000_000) as u64;
    let days = (total_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 { y + 1 } else { y }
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

// klog can be written in local time, which may be ahead of UTC. Allow for such
// offsets as well as ordinary clock skew without moving recent logs back a year.
const KLOG_FUTURE_SKEW_NS: u128 = 24 * 60 * 60 * 1_000_000_000;

fn is_utc_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// Extracts a UTC epoch-nanosecond timestamp from either an RFC3339 prefix or a Kubernetes
/// klog prefix (`[IWEF]MMDD HH:MM:SS.uuuuuu ...`).
fn extract_line_timestamp_ns(line: &str, reference_ns: u128) -> Option<u128> {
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
        // klog omits the year. Choose the latest occurrence that is not after the
        // reference time, allowing a small amount of future clock skew. Look back
        // across up to eight years to find the previous February 29.
        let ref_year = utc_year(reference_ns);
        let latest = reference_ns.saturating_add(KLOG_FUTURE_SKEW_NS);
        days_from_civil(ref_year, month, day)?;
        for year in (ref_year - 8..=ref_year + 1).rev() {
            if month == 2 && day == 29 && !is_utc_leap_year(year) {
                continue;
            }
            let days = days_from_civil(year, month, day)?;
            let secs = days * 86_400 + (hour * 3_600 + minute * 60 + second) as i64;
            if secs < 0 {
                return None;
            }
            let timestamp = u128::from(secs as u64) * 1_000_000_000 + u128::from(nanos);
            if timestamp <= latest {
                return Some(timestamp);
            }
        }
        return None;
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
    format_file_log_bytes_at(
        raw,
        tail_lines,
        since_cutoff_ns,
        limit_bytes,
        timestamps,
        now_epoch_ns(),
    )
}

fn format_file_log_bytes_at(
    raw: &str,
    tail_lines: Option<usize>,
    since_cutoff_ns: Option<u128>,
    limit_bytes: Option<usize>,
    timestamps: bool,
    reference_ns: u128,
) -> String {
    let trailing_newline = raw.ends_with('\n');
    let all_lines: Vec<&str> = raw.lines().collect();
    let lines: Vec<(&str, Option<u128>)> = if let Some(cutoff_ns) = since_cutoff_ns {
        let parsed: Vec<(&str, Option<u128>)> = all_lines
            .iter()
            .map(|&l| (l, extract_line_timestamp_ns(l, reference_ns)))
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
                    extract_line_timestamp_ns(l, reference_ns)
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
            if let Some(ref node_name) = pod_node_name {
                run_remote_attach_session(
                    &mut ws,
                    &store_owned,
                    node_name,
                    &ns_owned,
                    &name_owned,
                    container.as_deref(),
                    stdin,
                    stdout,
                    stderr,
                )
                .await;
            } else {
                run_attach_session(&mut ws, &logs, &ns_owned, &name_owned, container.as_deref())
                    .await;
            }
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

#[allow(clippy::too_many_arguments)]
async fn run_remote_attach_session<IO>(
    ws: &mut IO,
    store: &Arc<Store>,
    node_name: &str,
    ns: &str,
    name: &str,
    container: Option<&str>,
    stdin: bool,
    stdout: bool,
    stderr: bool,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    static REMOTE_ATTACH_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq_id = REMOTE_ATTACH_SEQ.fetch_add(1, Ordering::Relaxed);
    let req_id = format!("{}-{seq_id}", now_epoch_ns());

    let req = RemoteAttachRequest {
        req_id: req_id.clone(),
        namespace: ns.to_string(),
        pod_name: name.to_string(),
        container_name: container.map(str::to_string),
        stdin,
        stdout,
        stderr,
        timeout_secs: 120,
    };

    let req_key = format!("{POD_ATTACH_REQ_PREFIX}{node_name}/{req_id}");
    let in_prefix = format!("{POD_ATTACH_IN_PREFIX}{node_name}/{req_id}/");
    let out_prefix = format!("{POD_ATTACH_OUT_PREFIX}{req_id}/");

    let mut out_watch = store.watch(out_prefix.as_bytes().to_vec());
    let Ok(req_bytes) = serde_json::to_vec(&req) else {
        return;
    };
    if store.put(req_key.as_bytes().to_vec(), req_bytes).is_err() {
        return;
    }

    let mut ws_reader = WsFrameReader::new();
    let mut in_seq: u64 = 0;
    let mut stdin_closed_sent = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            ev = out_watch.recv() => {
                let Ok(ev) = ev else {
                    break;
                };
                if ev.kind != WatchEventKind::Put {
                    continue;
                }
                if let Some(ref val) = ev.value && let Ok(chunk) = serde_json::from_slice::<RemoteAttachOutputChunk>(val) {
                    match chunk {
                        RemoteAttachOutputChunk::Stdout { data_b64 } => {
                            if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(data_b64)
                                && write_ws_channel_frame(ws, CHANNEL_STDOUT, &raw).await.is_err()
                            {
                                break;
                            }
                        }
                        RemoteAttachOutputChunk::Stderr { data_b64 } => {
                            if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(data_b64)
                                && write_ws_channel_frame(ws, CHANNEL_STDERR, &raw).await.is_err()
                            {
                                break;
                            }
                        }
                        RemoteAttachOutputChunk::Done => break,
                    }
                }
            }
            frame = ws_reader.read_frame(ws) => {
                match frame {
                    Ok(Some((WS_OP_CLOSE, _))) | Ok(None) | Err(_) => {
                        if stdin
                            && !stdin_closed_sent
                            && let Ok(bytes) = serde_json::to_vec(&RemoteExecStdinChunk::Eof)
                        {
                            let k = format!("{in_prefix}{in_seq:08}");
                            let _ = store.put(k.into_bytes(), bytes);
                        }
                        break;
                    }
                    Ok(Some((WS_OP_PING, payload))) => {
                        let _ = write_ws_frame(ws, WS_OP_PONG, &payload).await;
                    }
                    Ok(Some((WS_OP_BINARY | WS_OP_TEXT, payload))) => {
                        if let Some((&ch, data)) = payload.split_first() {
                            if ch == CHANNEL_STDIN && stdin && !stdin_closed_sent {
                                let chunk = RemoteExecStdinChunk::Data {
                                    data_b64: base64::engine::general_purpose::STANDARD.encode(data),
                                };
                                if let Ok(bytes) = serde_json::to_vec(&chunk) {
                                    let k = format!("{in_prefix}{in_seq:08}");
                                    in_seq = in_seq.saturating_add(1);
                                    let _ = store.put(k.into_bytes(), bytes);
                                }
                            } else if ch == CHANNEL_CLOSE
                                && data.first() == Some(&CHANNEL_STDIN)
                                && stdin
                                && !stdin_closed_sent
                            {
                                stdin_closed_sent = true;
                                if let Ok(bytes) = serde_json::to_vec(&RemoteExecStdinChunk::Eof) {
                                    let k = format!("{in_prefix}{in_seq:08}");
                                    in_seq = in_seq.saturating_add(1);
                                    let _ = store.put(k.into_bytes(), bytes);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    cleanup_remote_exec_keys(store, &req_key, &in_prefix, &out_prefix);
    let status = json!({ "metadata": {}, "status": "Success" });
    let _ = write_ws_channel_frame(ws, CHANNEL_ERROR, status.to_string().as_bytes()).await;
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
    store: &Arc<Store>,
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
    let pod_node_name = resolve_pod_node_name(store, ns, name);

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
    let store_owned = Arc::clone(store);
    let ns_owned = ns.to_string();
    let name_owned = name.to_string();
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let mut ws = TokioIo::new(upgraded);
        if negotiated == Some("SPDY/3.1+portforward.k8s.io") {
            run_spdy_portforward_session(
                &mut ws,
                &store_owned,
                &ns_owned,
                &name_owned,
                pod_ip,
                pod_node_name.as_deref(),
            )
            .await;
        } else {
            run_portforward_session(
                &mut ws,
                &store_owned,
                &ns_owned,
                &name_owned,
                target_addr,
                target_port,
                pod_node_name.as_deref(),
            )
            .await;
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

enum PfUpstreamWrite {
    Data(Vec<u8>),
    Close,
}

enum SpdyOutEvent {
    Data {
        stream_id: u32,
        payload: Vec<u8>,
    },
    Fin {
        data_stream_id: u32,
        error_stream_id: Option<u32>,
    },
    Error {
        data_stream_id: u32,
        error_stream_id: Option<u32>,
        message: String,
    },
}

/// Attempts direct TCP connect to `pod_ip:port`, then local pod netns `127.0.0.1:port`,
/// then local loopback `127.0.0.1:port` (single-node hostNetwork).
async fn try_direct_or_local_netns_connect(
    ns: &str,
    name: &str,
    pod_ip: IpAddr,
    port: u16,
    allow_host_loopback: bool,
) -> Result<TcpStream, String> {
    let target_addr = SocketAddr::new(pod_ip, port);
    match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target_addr)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            Ok(s)
        }
        primary_err => {
            let pod_key = format!("pods/{ns}/{name}");
            let netns_path = tachyk_agent::pod_netns::pod_netns_names(&pod_key).netns_path;
            if std::path::Path::new(&netns_path).exists()
                && let Ok(s) = connect_in_pod_netns(&netns_path, port).await
            {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            let localhost_addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port);
            if allow_host_loopback
                && target_addr != localhost_addr
                && let Ok(Ok(s)) =
                    tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(localhost_addr))
                        .await
            {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(match primary_err {
                Ok(Err(e)) => format!("error forwarding port {port}: {e}"),
                _ => format!("timed out connecting to {target_addr}"),
            })
        }
    }
}

/// Spawns a port-forward upstream bridge for one SPDY/3.1 data stream.
/// Uses direct TCP / local pod-netns when reachable, falling back to store-backed
/// `tachyk-agent` pod-netns relay for worker-node `localhost` listeners.
#[allow(clippy::too_many_arguments)]
fn spawn_spdy_portforward_upstream(
    store: Arc<Store>,
    ns: String,
    name: String,
    pod_ip: IpAddr,
    pod_node_name: Option<String>,
    port: u16,
    data_stream_id: u32,
    error_stream_id: Option<u32>,
    mut client_rx: mpsc::Receiver<PfUpstreamWrite>,
    out_tx: mpsc::Sender<SpdyOutEvent>,
) {
    tokio::spawn(async move {
        // 1. Fast path: direct TCP to podIP:port or local pod netns.
        match try_direct_or_local_netns_connect(&ns, &name, pod_ip, port, pod_node_name.is_none())
            .await
        {
            Ok(tcp) => {
                let (mut tcp_read, mut tcp_write) = tcp.into_split();
                let writer = tokio::spawn(async move {
                    while let Some(msg) = client_rx.recv().await {
                        match msg {
                            PfUpstreamWrite::Data(bytes) => {
                                if tcp_write.write_all(&bytes).await.is_err() {
                                    break;
                                }
                            }
                            PfUpstreamWrite::Close => {
                                let _ = tcp_write.shutdown().await;
                                break;
                            }
                        }
                    }
                });
                let mut buf = [0u8; 8192];
                loop {
                    match tcp_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if out_tx
                                .send(SpdyOutEvent::Data {
                                    stream_id: data_stream_id,
                                    payload: buf[..n].to_vec(),
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
                writer.abort();
                let _ = out_tx
                    .send(SpdyOutEvent::Fin {
                        data_stream_id,
                        error_stream_id,
                    })
                    .await;
            }
            Err(direct_err) => {
                // 2. Multi-node worker fallback: relay via store to tachyk-agent pod netns.
                let Some(node_name) = pod_node_name else {
                    let _ = out_tx
                        .send(SpdyOutEvent::Error {
                            data_stream_id,
                            error_stream_id,
                            message: direct_err,
                        })
                        .await;
                    return;
                };

                static REMOTE_PF_SEQ: AtomicU64 = AtomicU64::new(1);
                let seq_id = REMOTE_PF_SEQ.fetch_add(1, Ordering::Relaxed);
                let req_id = format!("{}-{seq_id}", now_epoch_ns());
                let req = RemotePortForwardRequest {
                    req_id: req_id.clone(),
                    namespace: ns,
                    pod_name: name,
                    port,
                    timeout_secs: 120,
                };
                let req_key = format!("{POD_PF_REQ_PREFIX}{node_name}/{req_id}");
                let in_prefix = format!("{POD_PF_IN_PREFIX}{node_name}/{req_id}/");
                let out_prefix = format!("{POD_PF_OUT_PREFIX}{req_id}/");

                let mut out_watch = store.watch(out_prefix.as_bytes().to_vec());
                let Ok(req_bytes) = serde_json::to_vec(&req) else {
                    let _ = out_tx
                        .send(SpdyOutEvent::Error {
                            data_stream_id,
                            error_stream_id,
                            message: direct_err,
                        })
                        .await;
                    return;
                };
                if store.put(req_key.as_bytes().to_vec(), req_bytes).is_err() {
                    let _ = out_tx
                        .send(SpdyOutEvent::Error {
                            data_stream_id,
                            error_stream_id,
                            message: direct_err,
                        })
                        .await;
                    return;
                }

                let mut in_seq: u64 = 0;
                let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
                let mut sent_error = false;
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => break,
                        msg = client_rx.recv() => {
                            match msg {
                                Some(PfUpstreamWrite::Data(bytes)) => {
                                    let chunk = RemotePortForwardChunk::Data {
                                        data_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
                                    };
                                    if let Ok(raw) = serde_json::to_vec(&chunk) {
                                        let k = format!("{in_prefix}{in_seq:08}");
                                        in_seq = in_seq.saturating_add(1);
                                        let _ = store.put(k.into_bytes(), raw);
                                    }
                                }
                                Some(PfUpstreamWrite::Close) | None => {
                                    if let Ok(raw) = serde_json::to_vec(&RemotePortForwardChunk::Close) {
                                        let k = format!("{in_prefix}{in_seq:08}");
                                        in_seq = in_seq.saturating_add(1);
                                        let _ = store.put(k.into_bytes(), raw);
                                    }
                                }
                            }
                        }
                        ev = out_watch.recv() => {
                            let Ok(ev) = ev else {
                                break;
                            };
                            if ev.kind != WatchEventKind::Put {
                                continue;
                            }
                            if let Some(ref val) = ev.value && let Ok(chunk) = serde_json::from_slice::<RemotePortForwardChunk>(val) {
                                match chunk {
                                    RemotePortForwardChunk::Data { data_b64 } => {
                                        if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(data_b64)
                                            && out_tx
                                                .send(SpdyOutEvent::Data {
                                                    stream_id: data_stream_id,
                                                    payload: raw,
                                                })
                                                .await
                                                .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    RemotePortForwardChunk::Close => break,
                                    RemotePortForwardChunk::Error { message } => {
                                        sent_error = true;
                                        let _ = out_tx
                                            .send(SpdyOutEvent::Error {
                                                data_stream_id,
                                                error_stream_id,
                                                message,
                                            })
                                            .await;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                cleanup_remote_exec_keys(&store, &req_key, &in_prefix, &out_prefix);
                if !sent_error {
                    let _ = out_tx
                        .send(SpdyOutEvent::Fin {
                            data_stream_id,
                            error_stream_id,
                        })
                        .await;
                }
            }
        }
    });
}

/// Runs a Kubernetes `SPDY/3.1+portforward.k8s.io` WebSocket tunneling session (KEP-4006).
pub(crate) async fn run_spdy_portforward_session<IO>(
    ws: &mut IO,
    store: &Arc<Store>,
    ns: &str,
    name: &str,
    pod_ip: IpAddr,
    pod_node_name: Option<&str>,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut ws_reader = WsFrameReader::new();
    let mut framer = SpdyFramer::new();
    let mut error_streams: HashMap<String, u32> = HashMap::new();
    let mut data_writers: HashMap<u32, mpsc::Sender<PfUpstreamWrite>> = HashMap::new();
    let (out_tx, mut out_rx) = mpsc::channel::<SpdyOutEvent>(128);

    loop {
        tokio::select! {
            out = out_rx.recv() => {
                let Some(ev) = out else {
                    break;
                };
                match ev {
                    SpdyOutEvent::Data { stream_id, payload } => {
                        let frame = SpdyFramer::encode_data(stream_id, 0, &payload);
                        if write_ws_frame(ws, WS_OP_BINARY, &frame).await.is_err() {
                            return;
                        }
                    }
                    SpdyOutEvent::Fin { data_stream_id, error_stream_id } => {
                        data_writers.remove(&data_stream_id);
                        let data_fin = SpdyFramer::encode_data(data_stream_id, SPDY_FLAG_FIN, &[]);
                        if write_ws_frame(ws, WS_OP_BINARY, &data_fin).await.is_err() {
                            return;
                        }
                        if let Some(err_id) = error_stream_id {
                            let err_fin = SpdyFramer::encode_data(err_id, SPDY_FLAG_FIN, &[]);
                            if write_ws_frame(ws, WS_OP_BINARY, &err_fin).await.is_err() {
                                return;
                            }
                        }
                    }
                    SpdyOutEvent::Error { data_stream_id, error_stream_id, message } => {
                        data_writers.remove(&data_stream_id);
                        if let Some(err_id) = error_stream_id {
                            let err_frame = SpdyFramer::encode_data(err_id, SPDY_FLAG_FIN, message.as_bytes());
                            if write_ws_frame(ws, WS_OP_BINARY, &err_frame).await.is_err() {
                                return;
                            }
                        }
                        let data_fin = SpdyFramer::encode_data(data_stream_id, SPDY_FLAG_FIN, &[]);
                        if write_ws_frame(ws, WS_OP_BINARY, &data_fin).await.is_err() {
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
                    Ok(Some((WS_OP_BINARY, payload))) => {
                        framer.push_bytes(&payload);
                        loop {
                            match framer.next_frame() {
                                Ok(Some(SpdyFrame::Ping { ping_id })) => {
                                    let pong = SpdyFramer::encode_ping(ping_id);
                                    if write_ws_frame(ws, WS_OP_BINARY, &pong).await.is_err() {
                                        return;
                                    }
                                }
                                Ok(Some(SpdyFrame::SynStream { stream_id, headers, .. })) => {
                                    let Ok(reply) = framer.encode_syn_reply(stream_id, 0, &[]) else {
                                        return;
                                    };
                                    if write_ws_frame(ws, WS_OP_BINARY, &reply).await.is_err() {
                                        return;
                                    }
                                    let stream_type = headers
                                        .get("streamtype")
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    let req_id = headers
                                        .get("requestid")
                                        .cloned()
                                        .unwrap_or_else(|| "0".to_string());
                                    let port: u16 = headers
                                        .get("port")
                                        .and_then(|s| s.parse().ok())
                                        .unwrap_or(80);
                                    if stream_type.eq_ignore_ascii_case("error") {
                                        error_streams.insert(req_id, stream_id);
                                    } else if stream_type.eq_ignore_ascii_case("data") {
                                        let err_stream_id = error_streams.remove(&req_id);
                                        let (tx, rx) = mpsc::channel::<PfUpstreamWrite>(64);
                                        data_writers.insert(stream_id, tx);
                                        spawn_spdy_portforward_upstream(
                                            Arc::clone(store),
                                            ns.to_string(),
                                            name.to_string(),
                                            pod_ip,
                                            pod_node_name.map(str::to_string),
                                            port,
                                            stream_id,
                                            err_stream_id,
                                            rx,
                                            out_tx.clone(),
                                        );
                                    }
                                }
                                Ok(Some(SpdyFrame::Data { stream_id, flags, payload })) => {
                                    if !payload.is_empty() {
                                        let wu = SpdyFramer::encode_window_update(stream_id, payload.len() as u32);
                                        let _ = write_ws_frame(ws, WS_OP_BINARY, &wu).await;
                                        if let Some(tx) = data_writers.get(&stream_id) {
                                            let _ = tx.send(PfUpstreamWrite::Data(payload)).await;
                                        }
                                    }
                                    if (flags & SPDY_FLAG_FIN) != 0
                                        && let Some(tx) = data_writers.get(&stream_id)
                                    {
                                        let _ = tx.send(PfUpstreamWrite::Close).await;
                                    }
                                }
                                Ok(Some(SpdyFrame::RstStream { stream_id, .. })) => {
                                    if let Some(tx) = data_writers.remove(&stream_id) {
                                        let _ = tx.send(PfUpstreamWrite::Close).await;
                                    }
                                }
                                Ok(Some(SpdyFrame::GoAway { .. })) => return,
                                Ok(Some(_)) => {}
                                Ok(None) => break,
                                Err(_) => return,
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

async fn run_portforward_session<IO>(
    ws: &mut IO,
    _store: &Arc<Store>,
    ns: &str,
    name: &str,
    target_addr: SocketAddr,
    port: u16,
    _pod_node_name: Option<&str>,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let port_le = port.to_le_bytes();
    // Announce data channel (0) and error channel (1) with 2-byte little-endian port headers.
    if write_ws_channel_frame(ws, 0, &port_le).await.is_err()
        || write_ws_channel_frame(ws, 1, &port_le).await.is_err()
    {
        return;
    }

    let mut tcp =
        match try_direct_or_local_netns_connect(ns, name, target_addr.ip(), port, true).await {
            Ok(s) => s,
            Err(msg) => {
                let _ = write_ws_channel_frame(ws, 1, msg.as_bytes()).await;
                let _ = write_ws_frame(ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
                return;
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
    if let Err(msg) = validate_proxy_target_ip(target_addr.ip()) {
        return json_err_response(StatusCode::FORBIDDEN, "Forbidden", &msg, version);
    }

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
    if has_crlf_or_nul(&path_and_query)
        || has_crlf_or_nul(ns)
        || has_crlf_or_nul(raw_name)
        || content_type.is_some_and(has_crlf_or_nul)
    {
        return json_err_response(
            StatusCode::BAD_REQUEST,
            "BadRequest",
            "proxy request path or header contains forbidden control characters",
            version,
        );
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
    let forwarded_uri = format!(
        "/api/v1/namespaces/{ns}/{plural}/{raw_name}/proxy{}",
        match subpath {
            Some(p) if !p.is_empty() => format!("/{p}"),
            _ => "/".to_string(),
        }
    );
    let req_head = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {target_addr}\r\nX-Forwarded-Uri: {forwarded_uri}\r\n{ct_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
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

    let path_prepend = format!("/api/v1/namespaces/{ns}/{plural}/{raw_name}/proxy");
    let target_host = target_addr.to_string();

    let mut is_chunked = false;
    let mut resp_content_type: Option<String> = None;
    let mut resp_content_encoding: Option<String> = None;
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
            if k_lower == "content-type" {
                resp_content_type = Some(val_trimmed.to_string());
            } else if k_lower == "content-encoding" {
                resp_content_encoding = Some(val_trimmed.to_ascii_lowercase());
            }
            if (matches!(
                k_lower.as_str(),
                "content-type"
                    | "content-encoding"
                    | "location"
                    | "set-cookie"
                    | "cache-control"
                    | "vary"
                    | "www-authenticate"
            ) || k_lower.starts_with("x-"))
                && let Ok(hn) = HeaderName::from_bytes(k.trim().as_bytes())
            {
                let effective_val = if k_lower == "location" {
                    rewrite_proxy_url(val_trimmed, &target_host, None, &path_prepend)
                } else {
                    val_trimmed.to_string()
                };
                if let Ok(hv) = HeaderValue::from_str(&effective_val) {
                    forwarded_headers.push((hn, hv));
                }
            }
        }
    }

    let decoded_body = if is_chunked {
        decode_chunked_body(raw_body).unwrap_or_else(|| raw_body.to_vec())
    } else {
        raw_body.to_vec()
    };

    let is_html = resp_content_type
        .as_deref()
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|mt| mt.trim().eq_ignore_ascii_case("text/html"));

    let final_body = if is_html {
        rewrite_proxy_html_body(
            decoded_body,
            resp_content_encoding.as_deref(),
            &target_host,
            None,
            &path_prepend,
        )
    } else {
        decoded_body
    };

    let mut resp = Response::new(ShimBody::Full(Some(Bytes::from(final_body))));
    *resp.status_mut() = status_code;
    *resp.version_mut() = version;
    for (hn, hv) in forwarded_headers {
        resp.headers_mut().append(hn, hv);
    }
    resp
}

/// Rewrites a single URL attribute or `Location` header value for Kubernetes API server
/// resource proxying (`k8s.io/apimachinery/pkg/util/proxy/transport.go` `rewriteURL`).
pub(crate) fn rewrite_proxy_url(
    raw_url: &str,
    target_host: &str,
    request_host: Option<&str>,
    path_prepend: &str,
) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return raw_url.to_string();
    }

    // Scheme-relative URL: "//host/path"
    if let Some(rest) = trimmed.strip_prefix("//") {
        let (host, path_and_rest) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let same_host = host.eq_ignore_ascii_case(target_host)
            || request_host.is_some_and(|rh| host.eq_ignore_ascii_case(rh));
        if !same_host || !path_and_rest.starts_with('/') {
            return raw_url.to_string();
        }
        return prepend_proxy_path(path_prepend, path_and_rest);
    }

    // Absolute URL with scheme: "http://host/path" or "https://host/path"
    if let Some(scheme_end) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_end];
        if scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            let rest = &trimmed[scheme_end + 3..];
            let (host, path_and_rest) = match rest.find(['/', '?', '#']) {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            let same_host = host.eq_ignore_ascii_case(target_host)
                || request_host.is_some_and(|rh| host.eq_ignore_ascii_case(rh));
            if !same_host || !path_and_rest.starts_with('/') {
                return raw_url.to_string();
            }
            return prepend_proxy_path(path_prepend, path_and_rest);
        }
    }

    // Root-relative path: "/rewriteme"
    if trimmed.starts_with('/') {
        return prepend_proxy_path(path_prepend, trimmed);
    }

    // Relative path, fragment, query-only, mailto:, javascript:, etc.
    raw_url.to_string()
}

fn prepend_proxy_path(path_prepend: &str, path_and_rest: &str) -> String {
    let prepend = path_prepend.trim_end_matches('/');
    if path_and_rest == prepend
        || path_and_rest
            .strip_prefix(prepend)
            .is_some_and(|rem| rem.starts_with('/') || rem.starts_with('?') || rem.starts_with('#'))
    {
        return path_and_rest.to_string();
    }
    format!("{prepend}{path_and_rest}")
}

/// Returns whether `attr` on `tag` is a URL-valued HTML attribute per Kubernetes
/// `k8s.io/apimachinery/pkg/util/proxy/transport.go` (`atomsToAttrs`).
fn is_html_url_attr(tag: &str, attr: &str) -> bool {
    match tag {
        "a" | "area" | "base" | "link" => attr == "href",
        "applet" => attr == "codebase",
        "audio" | "embed" | "script" | "source" => attr == "src",
        "blockquote" | "del" | "ins" | "q" => attr == "cite",
        "body" => attr == "background",
        "button" => attr == "formaction",
        "command" => attr == "icon",
        "form" => attr == "action",
        "frame" | "iframe" => matches!(attr, "src" | "longdesc"),
        "head" => attr == "profile",
        "html" => attr == "manifest",
        "img" => matches!(attr, "src" | "longdesc" | "usemap"),
        "input" => matches!(attr, "src" | "usemap" | "formaction"),
        "object" => matches!(attr, "classid" | "codebase" | "data" | "usemap"),
        "video" => matches!(attr, "poster" | "src"),
        _ => false,
    }
}

/// Rewrites absolute/same-host URL attributes inside an HTML document.
pub(crate) fn rewrite_proxy_html(
    html: &str,
    target_host: &str,
    request_host: Option<&str>,
    path_prepend: &str,
) -> String {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 64);
    let mut i = 0usize;

    while i < len {
        let Some(lt_rel) = bytes[i..].iter().position(|&b| b == b'<') else {
            out.push_str(&html[i..]);
            break;
        };
        out.push_str(&html[i..i + lt_rel]);
        i += lt_rel;

        // HTML comment <!-- ... -->
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end_rel) = bytes[i + 4..].windows(3).position(|w| w == b"-->") {
                let end = i + 4 + end_rel + 3;
                out.push_str(&html[i..end]);
                i = end;
                continue;
            } else {
                out.push_str(&html[i..]);
                break;
            }
        }

        // Closing tag, DOCTYPE, or processing instruction: copy through '>'
        if i + 1 < len && matches!(bytes[i + 1], b'/' | b'!' | b'?') {
            if let Some(gt_rel) = bytes[i..].iter().position(|&b| b == b'>') {
                let end = i + gt_rel + 1;
                out.push_str(&html[i..end]);
                i = end;
                continue;
            } else {
                out.push_str(&html[i..]);
                break;
            }
        }

        // Start or self-closing tag: parse tag name
        let tag_start = i + 1;
        let mut p = tag_start;
        while p < len
            && (bytes[p].is_ascii_alphanumeric() || matches!(bytes[p], b'-' | b'_' | b':'))
        {
            p += 1;
        }
        if p == tag_start {
            out.push('<');
            i += 1;
            continue;
        }
        let tag_lower = html[tag_start..p].to_ascii_lowercase();
        out.push_str(&html[i..p]);
        i = p;

        // Parse attributes until '>'
        while i < len {
            // Preserve whitespace
            let ws_start = i;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push_str(&html[ws_start..i]);
            if i >= len {
                break;
            }
            if bytes[i] == b'>' {
                out.push('>');
                i += 1;
                break;
            }
            if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'>' {
                out.push_str("/>");
                i += 2;
                break;
            }

            // Attribute name
            let attr_start = i;
            while i < len
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'=' | b'>' | b'/')
            {
                i += 1;
            }
            if i == attr_start {
                out.push(bytes[i] as char);
                i += 1;
                continue;
            }
            let attr_lower = html[attr_start..i].to_ascii_lowercase();
            out.push_str(&html[attr_start..i]);

            // Optional whitespace + '='
            let eq_ws_start = i;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && bytes[i] == b'=' {
                i += 1;
                while i < len && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                out.push_str(&html[eq_ws_start..i]);
                if i >= len {
                    break;
                }
                let should_rewrite = is_html_url_attr(&tag_lower, &attr_lower);
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    let quote = bytes[i];
                    let val_start = i + 1;
                    if let Some(close_rel) = bytes[val_start..].iter().position(|&b| b == quote) {
                        let val_end = val_start + close_rel;
                        let val = &html[val_start..val_end];
                        out.push(quote as char);
                        if should_rewrite {
                            out.push_str(&rewrite_proxy_url(
                                val,
                                target_host,
                                request_host,
                                path_prepend,
                            ));
                        } else {
                            out.push_str(val);
                        }
                        out.push(quote as char);
                        i = val_end + 1;
                    } else {
                        out.push_str(&html[i..]);
                        i = len;
                    }
                } else {
                    let val_start = i;
                    while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                    let val = &html[val_start..i];
                    if should_rewrite {
                        out.push_str(&rewrite_proxy_url(
                            val,
                            target_host,
                            request_host,
                            path_prepend,
                        ));
                    } else {
                        out.push_str(val);
                    }
                }
            } else {
                out.push_str(&html[eq_ws_start..i]);
            }
        }
    }

    out
}

fn rewrite_proxy_html_body(
    body: Vec<u8>,
    content_encoding: Option<&str>,
    target_host: &str,
    request_host: Option<&str>,
    path_prepend: &str,
) -> Vec<u8> {
    use std::io::{Read, Write};
    match content_encoding.map(str::trim).unwrap_or("") {
        "" | "identity" => match std::str::from_utf8(&body) {
            Ok(html) => {
                rewrite_proxy_html(html, target_host, request_host, path_prepend).into_bytes()
            }
            Err(_) => body,
        },
        "gzip" => {
            let mut dec = flate2::read::GzDecoder::new(&body[..]);
            let mut plain = String::new();
            if dec.read_to_string(&mut plain).is_err() {
                return body;
            }
            let rewritten = rewrite_proxy_html(&plain, target_host, request_host, path_prepend);
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            if enc.write_all(rewritten.as_bytes()).is_err() {
                return body;
            }
            enc.finish().unwrap_or(body)
        }
        "deflate" => {
            let mut dec = flate2::read::DeflateDecoder::new(&body[..]);
            let mut plain = String::new();
            if dec.read_to_string(&mut plain).is_err() {
                return body;
            }
            let rewritten = rewrite_proxy_html(&plain, target_host, request_host, path_prepend);
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            if enc.write_all(rewritten.as_bytes()).is_err() {
                return body;
            }
            enc.finish().unwrap_or(body)
        }
        _ => body,
    }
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

fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn validate_proxy_target_ip(ip: IpAddr) -> Result<(), String> {
    let blocked = match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
            } else {
                let segs = v6.segments();
                let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
                let is_aws_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
                is_link_local || is_aws_imds_v6 || v6.is_unspecified() || v6.is_multicast()
            }
        }
    };
    if blocked {
        return Err(format!(
            "proxy target IP {ip} is blocked (link-local, metadata, multicast, or unspecified)"
        ));
    }
    Ok(())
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
        let mut raw = String::new();
        for i in 0..25u32 {
            let sec = 18 + (i * 200) / 1000;
            let usec = ((i * 200) % 1000) * 1000;
            raw.push_str(&format!(
                "I1224 14:57:{sec:02}.{usec:06}       1 logs_generator.go:76] {i} GET /api/v1/pods 200\n"
            ));
        }
        let older_cutoff = parse_rfc3339_to_epoch_ns("2026-12-24T14:57:18.000000Z").unwrap();
        let recent_cutoff = parse_rfc3339_to_epoch_ns("2026-12-24T14:57:21.000000Z").unwrap();
        for reference in [
            "2026-12-24T14:57:24Z",
            "2026-12-31T23:59:59Z",
            "2027-01-01T00:00:00Z",
            "2027-01-01T00:05:00Z",
            "2027-02-15T12:00:00Z",
            "2027-12-20T12:00:00Z",
        ] {
            let now = parse_rfc3339_to_epoch_ns(reference).unwrap();
            let older = format_file_log_bytes_at(&raw, None, Some(older_cutoff), None, false, now);
            let recent =
                format_file_log_bytes_at(&raw, None, Some(recent_cutoff), None, false, now);
            assert_eq!(older.lines().count(), 25, "reference: {reference}");
            assert_eq!(recent.lines().count(), 10, "reference: {reference}");
            assert!(recent.lines().count() < older.lines().count());

            let since_seconds = (now - recent_cutoff) / 1_000_000_000;
            let relative_cutoff = now.saturating_sub(since_seconds * 1_000_000_000);
            let relative =
                format_file_log_bytes_at(&raw, None, Some(relative_cutoff), None, false, now);
            assert_eq!(relative, recent, "reference: {reference}");

            let stamped = format_file_log_bytes_at(&raw, Some(1), None, None, true, now);
            assert!(
                stamped.starts_with("2026-12-24T14:57:22.800000000Z "),
                "reference: {reference}, got: {stamped}"
            );

            // Verify RFC3339-prefixed lines also filter accurately.
            let rfc_raw = "2026-12-24T14:57:18.100000000Z line0\n2026-12-24T14:57:20.500000000Z line1\n2026-12-24T14:57:22.900000000Z line2\n";
            let mid = parse_rfc3339_to_epoch_ns("2026-12-24T14:57:20.000000000Z").unwrap();
            let filtered = format_file_log_bytes_at(rfc_raw, None, Some(mid), None, false, now);
            let lines: Vec<&str> = filtered.lines().collect();
            assert_eq!(lines.len(), 2);
            assert!(lines[0].ends_with("line1"));
            assert!(lines[1].ends_with("line2"));
        }
    }

    #[test]
    fn klog_year_inference_handles_year_boundaries_and_clock_skew() {
        let cases = [
            (
                "2027-01-01T00:00:01Z",
                "I1231 23:59:59.500000 1 main.go:1] previous year",
                "2026-12-31T23:59:59.500000000Z",
            ),
            (
                "2027-01-01T00:00:00Z",
                "W0101 00:00:00 1 main.go:1] new year",
                "2027-01-01T00:00:00.000000000Z",
            ),
            (
                "2027-01-02T12:00:00Z",
                "E1115 08:30:00 1 main.go:1] older than December",
                "2026-11-15T08:30:00.000000000Z",
            ),
            (
                "2027-02-15T12:00:00Z",
                "F1231 23:00:00 1 main.go:1] read after January",
                "2026-12-31T23:00:00.000000000Z",
            ),
            (
                "2026-12-31T23:59:59Z",
                "I0101 00:00:02 1 main.go:1] skewed into next year",
                "2027-01-01T00:00:02.000000000Z",
            ),
            (
                "2026-12-31T23:59:59Z",
                "I1231 23:59:59.100000 1 main.go:1] fractional skew",
                "2026-12-31T23:59:59.100000000Z",
            ),
            (
                "2026-06-15T12:00:00Z",
                "I0615 12:00:05 1 main.go:1] same-day skew",
                "2026-06-15T12:00:05.000000000Z",
            ),
            (
                "2026-12-15T12:00:00Z",
                "I0105 12:00:00 1 main.go:1] earlier January",
                "2026-01-05T12:00:00.000000000Z",
            ),
            (
                "2026-06-15T12:00:00Z",
                "I0616 12:00:00 1 main.go:1] skew limit",
                "2026-06-16T12:00:00.000000000Z",
            ),
            (
                "2026-06-15T12:00:00Z",
                "I0616 12:00:00.000001 1 main.go:1] beyond skew limit",
                "2025-06-16T12:00:00.000001000Z",
            ),
            (
                "2028-02-28T23:59:59Z",
                "I0229 00:00:01 1 main.go:1] skewed leap day",
                "2028-02-29T00:00:01.000000000Z",
            ),
            (
                "2029-03-01T00:00:00Z",
                "I0229 10:00:00 1 main.go:1] previous leap day",
                "2028-02-29T10:00:00.000000000Z",
            ),
            (
                "2101-01-01T00:00:00Z",
                "I0229 10:00:00 1 main.go:1] leap day across century",
                "2096-02-29T10:00:00.000000000Z",
            ),
        ];
        for (reference, line, expected) in cases {
            let now = parse_rfc3339_to_epoch_ns(reference).unwrap();
            let parsed = extract_line_timestamp_ns(line, now).unwrap();
            assert_eq!(
                format_rfc3339_utc_ns(parsed),
                expected,
                "line: {line}, reference: {reference}"
            );
        }
        let now = parse_rfc3339_to_epoch_ns("2027-01-01T00:01:00Z").unwrap();
        let raw = "I1231 23:58:00 1 main.go:1] old\nI1231 23:59:59 1 main.go:1] recent\nI0101 00:00:30 1 main.go:1] new\n";
        let cutoff = parse_rfc3339_to_epoch_ns("2026-12-31T23:59:00Z").unwrap();
        assert_eq!(
            format_file_log_bytes_at(raw, None, Some(cutoff), None, false, now),
            "I1231 23:59:59 1 main.go:1] recent\nI0101 00:00:30 1 main.go:1] new\n"
        );
        assert_eq!(
            extract_line_timestamp_ns("I1301 00:00:00 invalid", now),
            None
        );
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

#[cfg(test)]
mod ws_proxy_conformance_tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn proxy_html_rewriting_matches_k8s_conformance_expectations() {
        let cases = [
            (
                "/api/v1/namespaces/proxy-4943/pods/proxy-service-28tx6:1080/proxy",
                r#"<a href="/rewriteme">test</a>"#,
                r#"<a href="/api/v1/namespaces/proxy-4943/pods/proxy-service-28tx6:1080/proxy/rewriteme">test</a>"#,
            ),
            (
                "/api/v1/namespaces/proxy-4943/pods/proxy-service-28tx6/proxy",
                r#"<a href="/rewriteme">test</a>"#,
                r#"<a href="/api/v1/namespaces/proxy-4943/pods/proxy-service-28tx6/proxy/rewriteme">test</a>"#,
            ),
            (
                "/api/v1/namespaces/proxy-4943/pods/http:proxy-service-28tx6:1080/proxy",
                r#"<a href="/rewriteme">test</a>"#,
                r#"<a href="/api/v1/namespaces/proxy-4943/pods/http:proxy-service-28tx6:1080/proxy/rewriteme">test</a>"#,
            ),
            (
                "/api/v1/namespaces/proxy-4943/pods/https:proxy-service-28tx6:443/proxy",
                r#"<a href="/tlsrewriteme">test</a>"#,
                r#"<a href="/api/v1/namespaces/proxy-4943/pods/https:proxy-service-28tx6:443/proxy/tlsrewriteme">test</a>"#,
            ),
        ];
        for (prepend, input, expected) in cases {
            assert_eq!(
                rewrite_proxy_html(input, "10.244.2.2:1080", None, prepend),
                expected
            );
        }

        // Relative, external, and already-prefixed links stay intact; img/src and form/action rewrite.
        let prepend = "/api/v1/namespaces/ns/services/svc:80/proxy";
        let mixed = concat!(
            r#"<a href="relative/path">rel</a>"#,
            r#"<a href="https://example.com/out">ext</a>"#,
            r#"<a href="http://10.244.2.2:80/same">same</a>"#,
            r#"<img src="/img.png" alt="/not-a-url"/>"#,
            r#"<form action='/submit?x=1'></form>"#,
            r#"<a href="/api/v1/namespaces/ns/services/svc:80/proxy/already">dup</a>"#,
        );
        let rewritten = rewrite_proxy_html(mixed, "10.244.2.2:80", None, prepend);
        assert!(rewritten.contains(r#"href="relative/path""#));
        assert!(rewritten.contains(r#"href="https://example.com/out""#));
        assert!(rewritten.contains(r#"href="/api/v1/namespaces/ns/services/svc:80/proxy/same""#));
        assert!(rewritten.contains(r#"src="/api/v1/namespaces/ns/services/svc:80/proxy/img.png""#));
        assert!(rewritten.contains(r#"alt="/not-a-url""#));
        assert!(
            rewritten
                .contains(r#"action='/api/v1/namespaces/ns/services/svc:80/proxy/submit?x=1'"#)
        );
        assert!(
            rewritten.contains(r#"href="/api/v1/namespaces/ns/services/svc:80/proxy/already""#)
        );

        // Location header rewriting
        assert_eq!(
            rewrite_proxy_url("/login", "10.244.2.2:80", None, prepend),
            "/api/v1/namespaces/ns/services/svc:80/proxy/login"
        );
        assert_eq!(
            rewrite_proxy_url("https://other.example/x", "10.244.2.2:80", None, prepend),
            "https://other.example/x"
        );
    }

    #[tokio::test]
    async fn handle_resource_proxy_rewrites_html_and_location_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let body = r#"<a href="/rewriteme">test</a>"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let pod_val = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "echo-pod", "namespace": "proxy-ns" },
            "spec": { "containers": [{ "name": "main", "ports": [{ "containerPort": addr.port() }] }] },
            "status": { "podIP": "127.0.0.1" }
        });
        store
            .put(
                b"k8s/v1/pods/proxy-ns/echo-pod".to_vec(),
                serde_json::to_vec(&pod_val).unwrap(),
            )
            .unwrap();

        let raw_name = format!("echo-pod:{}", addr.port());
        let resp = handle_resource_proxy(
            &store,
            "pods",
            "proxy-ns",
            &raw_name,
            None,
            None,
            &Method::GET,
            None,
            b"",
            Version::HTTP_11,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = match resp.into_body() {
            ShimBody::Full(Some(b)) => b,
            _ => panic!("expected full body"),
        };
        let body_str = String::from_utf8(body_bytes.to_vec()).unwrap();
        let expected = format!(
            r#"<a href="/api/v1/namespaces/proxy-ns/pods/{raw_name}/proxy/rewriteme">test</a>"#
        );
        assert_eq!(body_str, expected);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn spdy_portforward_tunnel_forwards_data_and_empty_error_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let backend = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = [0u8; 3];
            sock.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"def");
            let payload = vec![b'x'; 100];
            sock.write_all(&payload).await.unwrap();
            let _ = sock.shutdown().await;
        });

        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let (mut client_ws, mut server_ws) = tokio::io::duplex(65536);

        let store_c = Arc::clone(&store);
        let server_task = tokio::spawn(async move {
            run_spdy_portforward_session(
                &mut server_ws,
                &store_c,
                "default",
                "websocket-portforward",
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                None,
            )
            .await;
        });

        let mut client_framer = SpdyFramer::new();
        let mut client_reader = WsFrameReader::new();

        // 1. Open error stream (stream 1) and expect SYN_REPLY(1)
        let syn_err = client_framer
            .encode_syn_stream(
                1,
                0,
                &[
                    ("streamType".to_string(), "error".to_string()),
                    ("port".to_string(), target_port.to_string()),
                    ("requestID".to_string(), "0".to_string()),
                ],
            )
            .unwrap();
        write_ws_frame(&mut client_ws, WS_OP_BINARY, &syn_err)
            .await
            .unwrap();
        let (_, reply1_bytes) = client_reader
            .read_frame(&mut client_ws)
            .await
            .unwrap()
            .unwrap();
        client_framer.push_bytes(&reply1_bytes);
        assert!(matches!(
            client_framer.next_frame().unwrap().unwrap(),
            SpdyFrame::SynReply { stream_id: 1, .. }
        ));

        // 2. Open data stream (stream 3) and expect SYN_REPLY(3)
        let syn_data = client_framer
            .encode_syn_stream(
                3,
                0,
                &[
                    ("streamType".to_string(), "data".to_string()),
                    ("port".to_string(), target_port.to_string()),
                    ("requestID".to_string(), "0".to_string()),
                ],
            )
            .unwrap();
        write_ws_frame(&mut client_ws, WS_OP_BINARY, &syn_data)
            .await
            .unwrap();
        let (_, reply3_bytes) = client_reader
            .read_frame(&mut client_ws)
            .await
            .unwrap()
            .unwrap();
        client_framer.push_bytes(&reply3_bytes);
        assert!(matches!(
            client_framer.next_frame().unwrap().unwrap(),
            SpdyFrame::SynReply { stream_id: 3, .. }
        ));

        // 3. Write "def" on data stream 3 and read until both data (3) and error (1) receive FIN
        let data_frame = SpdyFramer::encode_data(3, 0, b"def");
        write_ws_frame(&mut client_ws, WS_OP_BINARY, &data_frame)
            .await
            .unwrap();

        let mut received_data = Vec::new();
        let mut received_err = Vec::new();
        let mut data_fin = false;
        let mut err_fin = false;
        while !(data_fin && err_fin) {
            let (op, payload) = client_reader
                .read_frame(&mut client_ws)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(op, WS_OP_BINARY);
            client_framer.push_bytes(&payload);
            while let Some(f) = client_framer.next_frame().unwrap() {
                if let SpdyFrame::Data {
                    stream_id,
                    flags,
                    payload,
                } = f
                {
                    if stream_id == 3 {
                        received_data.extend_from_slice(&payload);
                        if (flags & SPDY_FLAG_FIN) != 0 {
                            data_fin = true;
                        }
                    } else if stream_id == 1 {
                        received_err.extend_from_slice(&payload);
                        if (flags & SPDY_FLAG_FIN) != 0 {
                            err_fin = true;
                        }
                    }
                }
            }
        }

        assert_eq!(received_data, vec![b'x'; 100]);
        assert!(received_err.is_empty(), "error stream must be empty");

        let _ = write_ws_frame(&mut client_ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
        server_task.await.unwrap();
        backend.await.unwrap();
    }

    #[tokio::test]
    async fn spdy_portforward_tunnel_relays_via_store_for_worker_localhost() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let (mut client_ws, mut server_ws) = tokio::io::duplex(65536);

        // Simulated worker-node agent relay watching pod_pf/req/worker-1/
        let agent_store = Arc::clone(&store);
        let agent_task = tokio::spawn(async move {
            let mut req_watch =
                agent_store.watch(format!("{POD_PF_REQ_PREFIX}worker-1/").into_bytes());
            let ev = req_watch.recv().await.unwrap();
            let req: RemotePortForwardRequest =
                serde_json::from_slice(ev.value.as_ref().unwrap()).unwrap();
            assert_eq!(req.port, 80);

            let in_prefix = format!("{POD_PF_IN_PREFIX}worker-1/{}/", req.req_id);
            let mut in_watch = agent_store.watch(in_prefix.clone().into_bytes());
            let mut got = Vec::new();
            for e in agent_store.list_prefix(in_prefix.as_bytes()) {
                if let Ok(RemotePortForwardChunk::Data { data_b64 }) =
                    serde_json::from_slice(&e.value)
                {
                    got.extend_from_slice(
                        &base64::engine::general_purpose::STANDARD
                            .decode(data_b64)
                            .unwrap(),
                    );
                }
            }
            while got.len() < 3 {
                let ev = in_watch.recv().await.unwrap();
                if let Some(ref val) = ev.value
                    && let Ok(RemotePortForwardChunk::Data { data_b64 }) =
                        serde_json::from_slice(val)
                {
                    got.extend_from_slice(
                        &base64::engine::general_purpose::STANDARD
                            .decode(data_b64)
                            .unwrap(),
                    );
                }
            }
            assert_eq!(&got, b"def");

            let out_prefix = format!("{POD_PF_OUT_PREFIX}{}/", req.req_id);
            let reply = RemotePortForwardChunk::Data {
                data_b64: base64::engine::general_purpose::STANDARD.encode(b"xxxxx"),
            };
            agent_store
                .put(
                    format!("{out_prefix}00000000").into_bytes(),
                    serde_json::to_vec(&reply).unwrap(),
                )
                .unwrap();
            agent_store
                .put(
                    format!("{out_prefix}00000001").into_bytes(),
                    serde_json::to_vec(&RemotePortForwardChunk::Close).unwrap(),
                )
                .unwrap();
        });

        let store_c = Arc::clone(&store);
        let server_task = tokio::spawn(async move {
            // Use an unreachable loopback port (127.0.0.1:80 is not bound on test host) so direct
            // connect fails immediately and falls back to the worker-1 store relay.
            run_spdy_portforward_session(
                &mut server_ws,
                &store_c,
                "default",
                "localhost-pod",
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                Some("worker-1"),
            )
            .await;
        });

        let mut client_framer = SpdyFramer::new();
        let mut client_reader = WsFrameReader::new();
        let syn_err = client_framer
            .encode_syn_stream(
                1,
                0,
                &[
                    ("streamType".to_string(), "error".to_string()),
                    ("port".to_string(), "80".to_string()),
                    ("requestID".to_string(), "0".to_string()),
                ],
            )
            .unwrap();
        write_ws_frame(&mut client_ws, WS_OP_BINARY, &syn_err)
            .await
            .unwrap();
        let (_, r1) = client_reader
            .read_frame(&mut client_ws)
            .await
            .unwrap()
            .unwrap();
        client_framer.push_bytes(&r1);
        assert!(matches!(
            client_framer.next_frame().unwrap().unwrap(),
            SpdyFrame::SynReply { stream_id: 1, .. }
        ));

        let syn_data = client_framer
            .encode_syn_stream(
                3,
                0,
                &[
                    ("streamType".to_string(), "data".to_string()),
                    ("port".to_string(), "80".to_string()),
                    ("requestID".to_string(), "0".to_string()),
                ],
            )
            .unwrap();
        write_ws_frame(&mut client_ws, WS_OP_BINARY, &syn_data)
            .await
            .unwrap();
        let (_, r3) = client_reader
            .read_frame(&mut client_ws)
            .await
            .unwrap()
            .unwrap();
        client_framer.push_bytes(&r3);
        assert!(matches!(
            client_framer.next_frame().unwrap().unwrap(),
            SpdyFrame::SynReply { stream_id: 3, .. }
        ));

        write_ws_frame(
            &mut client_ws,
            WS_OP_BINARY,
            &SpdyFramer::encode_data(3, 0, b"def"),
        )
        .await
        .unwrap();

        let mut data_out = Vec::new();
        let mut err_out = Vec::new();
        let mut data_fin = false;
        let mut err_fin = false;
        while !(data_fin && err_fin) {
            let (_, payload) = client_reader
                .read_frame(&mut client_ws)
                .await
                .unwrap()
                .unwrap();
            client_framer.push_bytes(&payload);
            while let Some(f) = client_framer.next_frame().unwrap() {
                if let SpdyFrame::Data {
                    stream_id,
                    flags,
                    payload,
                } = f
                {
                    if stream_id == 3 {
                        data_out.extend_from_slice(&payload);
                        if (flags & SPDY_FLAG_FIN) != 0 {
                            data_fin = true;
                        }
                    } else if stream_id == 1 {
                        err_out.extend_from_slice(&payload);
                        if (flags & SPDY_FLAG_FIN) != 0 {
                            err_fin = true;
                        }
                    }
                }
            }
        }
        assert_eq!(data_out, b"xxxxx");
        assert!(err_out.is_empty());

        let _ = write_ws_frame(&mut client_ws, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
        server_task.await.unwrap();
        agent_task.await.unwrap();
    }

    #[tokio::test]
    async fn remote_attach_v5_delivers_stdin_and_close_frame_over_store_relay() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let (mut client_ws, mut server_ws) = tokio::io::duplex(65536);

        let agent_store = Arc::clone(&store);
        let agent_task = tokio::spawn(async move {
            let mut req_watch =
                agent_store.watch(format!("{POD_ATTACH_REQ_PREFIX}worker-1/").into_bytes());
            let ev = req_watch.recv().await.unwrap();
            let req: RemoteAttachRequest =
                serde_json::from_slice(ev.value.as_ref().unwrap()).unwrap();
            assert!(req.stdin);
            assert_eq!(req.container_name.as_deref(), Some("main"));

            let in_prefix = format!("{POD_ATTACH_IN_PREFIX}worker-1/{}/", req.req_id);
            let mut in_watch = agent_store.watch(in_prefix.clone().into_bytes());
            let mut received = Vec::new();
            let mut saw_eof = false;
            for e in agent_store.list_prefix(in_prefix.as_bytes()) {
                if let Ok(chunk) = serde_json::from_slice::<RemoteExecStdinChunk>(&e.value) {
                    match chunk {
                        RemoteExecStdinChunk::Data { data_b64 } => {
                            received.extend_from_slice(
                                &base64::engine::general_purpose::STANDARD
                                    .decode(data_b64)
                                    .unwrap(),
                            );
                        }
                        RemoteExecStdinChunk::Eof => saw_eof = true,
                    }
                }
            }
            while !saw_eof {
                let ev = in_watch.recv().await.unwrap();
                if let Some(ref val) = ev.value
                    && let Ok(chunk) = serde_json::from_slice::<RemoteExecStdinChunk>(val)
                {
                    match chunk {
                        RemoteExecStdinChunk::Data { data_b64 } => {
                            received.extend_from_slice(
                                &base64::engine::general_purpose::STANDARD
                                    .decode(data_b64)
                                    .unwrap(),
                            );
                        }
                        RemoteExecStdinChunk::Eof => saw_eof = true,
                    }
                }
            }
            assert_eq!(received, b"attached");

            let out_prefix = format!("{POD_ATTACH_OUT_PREFIX}{}/", req.req_id);
            let out_chunk = RemoteAttachOutputChunk::Stdout {
                data_b64: base64::engine::general_purpose::STANDARD
                    .encode(b"attached\nstdin closed\n"),
            };
            agent_store
                .put(
                    format!("{out_prefix}00000000").into_bytes(),
                    serde_json::to_vec(&out_chunk).unwrap(),
                )
                .unwrap();
            agent_store
                .put(
                    format!("{out_prefix}00000001").into_bytes(),
                    serde_json::to_vec(&RemoteAttachOutputChunk::Done).unwrap(),
                )
                .unwrap();
        });

        let store_c = Arc::clone(&store);
        let server_task = tokio::spawn(async move {
            run_remote_attach_session(
                &mut server_ws,
                &store_c,
                "worker-1",
                "default",
                "websocket-attach",
                Some("main"),
                true,
                true,
                true,
            )
            .await;
        });

        // Client sends stdin "attached" on CHANNEL_STDIN (0), then v5 CHANNEL_CLOSE [255, 0]
        write_ws_channel_frame(&mut client_ws, CHANNEL_STDIN, b"attached")
            .await
            .unwrap();
        write_ws_channel_frame(&mut client_ws, CHANNEL_CLOSE, &[CHANNEL_STDIN])
            .await
            .unwrap();

        let mut reader = WsFrameReader::new();
        let mut stdout = Vec::new();
        let mut status_json = String::new();
        loop {
            let Some((op, payload)) = reader.read_frame(&mut client_ws).await.unwrap() else {
                break;
            };
            if op == WS_OP_CLOSE {
                break;
            }
            if let Some((&ch, data)) = payload.split_first() {
                if ch == CHANNEL_STDOUT {
                    stdout.extend_from_slice(data);
                } else if ch == CHANNEL_ERROR {
                    status_json.push_str(&String::from_utf8_lossy(data));
                }
            }
        }
        assert_eq!(stdout, b"attached\nstdin closed\n");
        assert!(status_json.contains("\"Success\""), "status={status_json}");

        server_task.await.unwrap();
        agent_task.await.unwrap();
    }
}

#[cfg(test)]
mod proxy_security_pass2_tests {
    use super::*;

    #[test]
    fn proxy_blocks_imds_and_link_local_ips() {
        assert!(validate_proxy_target_ip("169.254.169.254".parse().unwrap()).is_err());
        assert!(validate_proxy_target_ip("::ffff:169.254.169.254".parse().unwrap()).is_err());
        assert!(validate_proxy_target_ip("fe80::1".parse().unwrap()).is_err());
        assert!(validate_proxy_target_ip("fd00:ec2::254".parse().unwrap()).is_err());
        assert!(validate_proxy_target_ip("0.0.0.0".parse().unwrap()).is_err());
        assert!(validate_proxy_target_ip("10.244.0.15".parse().unwrap()).is_ok());
        assert!(validate_proxy_target_ip("127.0.0.1".parse().unwrap()).is_ok());
    }

    #[test]
    fn proxy_detects_crlf_and_nul_header_injection() {
        assert!(has_crlf_or_nul("application/json\r\nX-Injected: 1"));
        assert!(has_crlf_or_nul("foo\nbar"));
        assert!(has_crlf_or_nul("foo\0bar"));
        assert!(!has_crlf_or_nul("application/json; charset=utf-8"));
    }
}
