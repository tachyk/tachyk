//! Live API authentication gate for the defensive security CI suite.
//!
//! Connects to a running tachyk serve Kubernetes HTTP shim that was started
//! with RBAC and static bearer tokens, downloads the served OpenAPI v2
//! document, and checks every documented operation:
//!
//! - requests without credentials, and requests with an invalid bearer token,
//!   must be rejected with 401 Unauthorized or 403 Forbidden;
//! - requests with the configured admin bearer token must not be rejected
//!   with 401 or 403.
//!
//! Any deviation, connection error, or incomplete OpenAPI document fails the gate.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const TIMEOUT: Duration = Duration::from_secs(10);

struct Target {
    host: String,
    port: u16,
}

struct Response {
    status: u16,
    body: Vec<u8>,
}

fn parse_base_url(url: &str) -> Result<Target, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("base URL must start with http://, got {url}"))?;
    let authority = rest.trim_end_matches('/');
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in base URL {url}"))?,
        ),
        None => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return Err(format!("missing host in base URL {url}"));
    }
    Ok(Target { host, port })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("malformed chunked body")?;
        let size_text = String::from_utf8_lossy(&body[..line_end]);
        let size_text = size_text.split(';').next().unwrap_or("").trim().to_string();
        let size = usize::from_str_radix(&size_text, 16).map_err(|_| "invalid chunk size")?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size {
            return Err("truncated chunked body".into());
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size..];
        if body.starts_with(b"\r\n") {
            body = &body[2..];
        }
    }
}

fn request(
    target: &Target,
    method: &str,
    path: &str,
    bearer: Option<&str>,
) -> Result<Response, String> {
    let addr = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {}: {e}", target.host))?
        .next()
        .ok_or_else(|| format!("cannot resolve {}", target.host))?;
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT)
        .map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    stream.set_read_timeout(Some(TIMEOUT)).ok();
    stream.set_write_timeout(Some(TIMEOUT)).ok();

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json\r\nConnection: close\r\n",
        target.host, target.port
    );
    if let Some(token) = bearer {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if matches!(method, "POST" | "PUT" | "PATCH") {
        req.push_str("Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    } else {
        req.push_str("\r\n");
    }
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("{method} {path}: write failed: {e}"))?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    let mut head_end = None;
    let mut expected_total: Option<usize> = None;
    let mut chunked = false;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(format!("{method} {path}: read timed out"));
            }
            Err(e) => return Err(format!("{method} {path}: read failed: {e}")),
        }
        if head_end.is_none()
            && let Some(pos) = find_header_end(&buf)
        {
            head_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
            chunked = head.contains("transfer-encoding: chunked");
            if !chunked
                && let Some(len) = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
            {
                expected_total = Some(pos + 4 + len);
            }
        }
        if let Some(total) = expected_total
            && buf.len() >= total
        {
            // Status and body are complete; do not wait for the peer to close.
            break;
        }
    }
    let head_end = head_end.ok_or_else(|| format!("{method} {path}: malformed HTTP response"))?;
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("{method} {path}: missing HTTP status"))?;
    let raw_body = &buf[head_end..];
    let body = if chunked {
        decode_chunked(raw_body)?
    } else {
        raw_body.to_vec()
    };
    Ok(Response { status, body })
}

/// Extracts the path templates and their declared methods from an OpenAPI v2
/// document without pulling a JSON parser into xtask.
fn openapi_operations(doc: &str) -> Vec<(String, String)> {
    let Some(paths_at) = doc.find("\"paths\"") else {
        return Vec::new();
    };
    let bytes = doc.as_bytes();
    let mut i = paths_at + "\"paths\"".len();
    while i < bytes.len() && bytes[i] != b'{' {
        i += 1;
    }
    if i >= bytes.len() {
        return Vec::new();
    }
    let mut ops = Vec::new();
    let mut depth = 0usize;
    let mut current_path: Option<String> = None;
    let mut methods_seen: BTreeSet<String> = BTreeSet::new();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && bytes[j] != b'"' {
                    if bytes[j] == b'\\' {
                        j += 1;
                    }
                    j += 1;
                }
                let text = &doc[start..j.min(bytes.len())];
                let mut k = j + 1;
                while k < bytes.len() && (bytes[k] as char).is_whitespace() {
                    k += 1;
                }
                let is_key = k < bytes.len() && bytes[k] == b':';
                if is_key && depth == 1 && text.starts_with('/') {
                    if let Some(p) = current_path.take() {
                        push_ops(&mut ops, &p, &methods_seen);
                    }
                    current_path = Some(text.to_string());
                    methods_seen.clear();
                } else if is_key
                    && depth == 2
                    && METHODS.iter().any(|m| m.eq_ignore_ascii_case(text))
                {
                    methods_seen.insert(text.to_ascii_uppercase());
                }
                i = j + 1;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(p) = current_path.take() {
        push_ops(&mut ops, &p, &methods_seen);
    }
    ops
}

fn push_ops(ops: &mut Vec<(String, String)>, path: &str, methods: &BTreeSet<String>) {
    if methods.is_empty() {
        ops.push(("GET".to_string(), path.to_string()));
    }
    for m in methods {
        ops.push((m.clone(), path.to_string()));
    }
}

fn concrete_path(template: &str) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let Some(close) = rest[open..].find('}') else {
            break;
        };
        let name = &rest[open + 1..open + close];
        out.push_str(if name == "namespace" {
            "default"
        } else {
            "ci-auth-probe"
        });
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out
}

fn read_token_file(path: &std::path::Path) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot inspect token file {}: {e}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "token file {} has mode {mode:04o} and is accessible by group or others; run chmod 0600",
            path.display()
        ));
    }
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read token file {}: {e}", path.display()))?;
    let token = content.trim_end_matches(['\n', '\r']).to_string();
    if token.is_empty() {
        return Err(format!("token file {} is empty", path.display()));
    }
    Ok(token)
}

/// Runs the gate. args accepts --base-url <url> and --token-file <path>.
///
/// The admin bearer token is read from --token-file (mode 0600 or stricter) or
/// from TACHYK_API_AUTH_TOKEN, and defaults to the CI test token. `--token`
/// would put the token in the process arguments, so it is rejected.
pub fn check(args: &[String]) -> bool {
    let mut base_url = "http://127.0.0.1:6443".to_string();
    let mut token = std::env::var("TACHYK_API_AUTH_TOKEN")
        .ok()
        .map(|t| t.trim_end_matches(['\n', '\r']).to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "ci-admin-token".to_string());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base-url" if i + 1 < args.len() => base_url = args[i + 1].clone(),
            "--token-file" if i + 1 < args.len() => {
                match read_token_file(std::path::Path::new(&args[i + 1])) {
                    Ok(t) => token = t,
                    Err(e) => {
                        eprintln!("api-auth-check: {e}");
                        return false;
                    }
                }
            }
            "--token" => {
                eprintln!(
                    "api-auth-check: --token puts the token in the process arguments, where local users can read it; use --token-file <path> or TACHYK_API_AUTH_TOKEN"
                );
                return false;
            }
            other => {
                eprintln!("api-auth-check: unexpected argument {other}");
                return false;
            }
        }
        i += 2;
    }
    let target = match parse_base_url(&base_url) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("api-auth-check: {e}");
            return false;
        }
    };

    let doc = match request(&target, "GET", "/openapi/v2", Some(&token)) {
        Ok(r) if r.status == 200 => String::from_utf8_lossy(&r.body).into_owned(),
        Ok(r) => {
            eprintln!(
                "api-auth-check: GET /openapi/v2 returned {} (expected 200)",
                r.status
            );
            return false;
        }
        Err(e) => {
            eprintln!("api-auth-check: {e}");
            return false;
        }
    };
    let ops = openapi_operations(&doc);
    if ops.len() < 50 {
        eprintln!(
            "api-auth-check: OpenAPI document lists only {} operations; refusing to pass an incomplete gate",
            ops.len()
        );
        return false;
    }

    let mut failures = 0usize;
    let mut checked = 0usize;
    for (method, template) in &ops {
        let path = concrete_path(template);
        for (label, bearer) in [
            ("missing credentials", None),
            ("invalid bearer token", Some("ci-invalid-token")),
        ] {
            checked += 1;
            match request(&target, method, &path, bearer) {
                Ok(r) if r.status == 401 || r.status == 403 => {}
                Ok(r) => {
                    failures += 1;
                    if failures <= 40 {
                        eprintln!(
                            "api-auth-check: {method} {template} with {label} returned {} (expected 401 or 403)",
                            r.status
                        );
                    }
                }
                Err(e) => {
                    failures += 1;
                    eprintln!("api-auth-check: {e}");
                }
            }
        }
        checked += 1;
        match request(&target, method, &path, Some(&token)) {
            Ok(r) if r.status == 401 || r.status == 403 => {
                failures += 1;
                if failures <= 40 {
                    eprintln!(
                        "api-auth-check: {method} {template} with the admin token returned {} (expected an authorized response)",
                        r.status
                    );
                }
            }
            Ok(_) => {}
            Err(e) => {
                failures += 1;
                eprintln!("api-auth-check: {e}");
            }
        }
    }

    println!(
        "api-auth-check: {} operations, {checked} requests, {failures} failure(s)",
        ops.len()
    );
    failures == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_paths_and_methods() {
        let doc = r#"{"definitions":{"x":{"paths":"/not-a-path"}},"paths":{"/api/v1/pods":{"get":{"responses":{}},"post":{}},"/api/v1/namespaces/{namespace}/pods/{name}":{"delete":{},"parameters":[]}},"swagger":"2.0"}"#;
        let ops = openapi_operations(doc);
        assert_eq!(
            ops,
            vec![
                ("GET".to_string(), "/api/v1/pods".to_string()),
                ("POST".to_string(), "/api/v1/pods".to_string()),
                (
                    "DELETE".to_string(),
                    "/api/v1/namespaces/{namespace}/pods/{name}".to_string()
                ),
            ]
        );
    }

    #[test]
    fn substitutes_path_parameters() {
        assert_eq!(
            concrete_path("/api/v1/namespaces/{namespace}/pods/{name}"),
            "/api/v1/namespaces/default/pods/ci-auth-probe"
        );
    }
}
