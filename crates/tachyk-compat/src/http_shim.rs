use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tachyk_store::{Store, WatchEventKind};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

static UID_SEQ: AtomicU64 = AtomicU64::new(1);

const K8S_PREFIX: &str = "k8s/";

struct ResourceMeta {
    api_version: &'static str,
    kind: &'static str,
    list_kind: &'static str,
    namespaced: bool,
}

fn lookup_resource(group: &str, plural: &str) -> Option<ResourceMeta> {
    match (group, plural) {
        ("v1", "namespaces") => Some(ResourceMeta {
            api_version: "v1",
            kind: "Namespace",
            list_kind: "NamespaceList",
            namespaced: false,
        }),
        ("v1", "nodes") => Some(ResourceMeta {
            api_version: "v1",
            kind: "Node",
            list_kind: "NodeList",
            namespaced: false,
        }),
        ("v1", "pods") => Some(ResourceMeta {
            api_version: "v1",
            kind: "Pod",
            list_kind: "PodList",
            namespaced: true,
        }),
        ("v1", "services") => Some(ResourceMeta {
            api_version: "v1",
            kind: "Service",
            list_kind: "ServiceList",
            namespaced: true,
        }),
        ("v1", "configmaps") => Some(ResourceMeta {
            api_version: "v1",
            kind: "ConfigMap",
            list_kind: "ConfigMapList",
            namespaced: true,
        }),
        ("v1", "secrets") => Some(ResourceMeta {
            api_version: "v1",
            kind: "Secret",
            list_kind: "SecretList",
            namespaced: true,
        }),
        ("apps/v1", "deployments") => Some(ResourceMeta {
            api_version: "apps/v1",
            kind: "Deployment",
            list_kind: "DeploymentList",
            namespaced: true,
        }),
        _ => None,
    }
}

fn rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!("2026-12-23T00:00:{:02}Z", secs % 60)
}

fn next_uid() -> String {
    let seq = UID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    format!("tachyk-{ns:016x}-{seq:08x}")
}

fn k8s_status_error(code: u16, reason: &str, message: &str) -> Value {
    json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": message,
        "reason": reason,
        "code": code
    })
}

fn parse_query(qs: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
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

fn matches_label_selector(obj: &Value, selector: &str) -> bool {
    if selector.trim().is_empty() {
        return true;
    }
    let labels = obj
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object);
    for expr in selector.split(',') {
        let e = expr.trim();
        if e.is_empty() {
            continue;
        }
        if let Some((k, v)) = e.split_once("!=") {
            let actual = labels.and_then(|m| m.get(k.trim())).and_then(Value::as_str);
            if actual == Some(v.trim()) {
                return false;
            }
        } else if let Some((k, v)) = e.split_once('=') {
            let actual = labels.and_then(|m| m.get(k.trim())).and_then(Value::as_str);
            if actual != Some(v.trim()) {
                return false;
            }
        } else if labels.is_none_or(|m| !m.contains_key(e)) {
            return false;
        }
    }
    true
}

fn merge_json(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) => {
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge_json(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

fn storage_key(group: &str, plural: &str, ns: Option<&str>, name: &str) -> String {
    match ns {
        Some(n) => format!("{K8S_PREFIX}{group}/{plural}/{n}/{name}"),
        None => format!("{K8S_PREFIX}{group}/{plural}/_cluster/{name}"),
    }
}

fn storage_prefix(group: &str, plural: &str, ns: Option<&str>) -> String {
    match ns {
        Some(n) => format!("{K8S_PREFIX}{group}/{plural}/{n}/"),
        None => format!("{K8S_PREFIX}{group}/{plural}/"),
    }
}

struct ParsedRoute<'a> {
    group: &'a str,
    plural: &'a str,
    namespace: Option<&'a str>,
    name: Option<&'a str>,
}

fn parse_resource_route(path: &str) -> Option<ParsedRoute<'_>> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 3 {
        return None;
    }
    if segs[0] == "api" && segs[1] == "v1" {
        return parse_group_tail("v1", &segs[2..]);
    }
    if segs[0] == "apis" && segs.len() >= 4 && segs[1] == "apps" && segs[2] == "v1" {
        return parse_group_tail("apps/v1", &segs[3..]);
    }
    None
}

fn parse_group_tail<'a>(group: &'a str, tail: &[&'a str]) -> Option<ParsedRoute<'a>> {
    match tail {
        ["namespaces", ns, plural] => Some(ParsedRoute {
            group,
            plural,
            namespace: Some(ns),
            name: None,
        }),
        ["namespaces", ns, plural, name] => Some(ParsedRoute {
            group,
            plural,
            namespace: Some(ns),
            name: Some(name),
        }),
        [plural] => Some(ParsedRoute {
            group,
            plural,
            namespace: None,
            name: None,
        }),
        [plural, name] => Some(ParsedRoute {
            group,
            plural,
            namespace: None,
            name: Some(name),
        }),
        _ => None,
    }
}

/// Starts the Kubernetes HTTP/1.1 JSON compatibility shim backed directly by `tachyk_store::Store`.
pub async fn serve_k8s_http_shim<F>(
    bind_addr: SocketAddr,
    store: Arc<Store>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let listener = TcpListener::bind(bind_addr).await?;
    serve_k8s_http_on_listener(listener, store, shutdown).await
}

pub async fn serve_k8s_http_on_listener<F>(
    listener: TcpListener,
    store: Arc<Store>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            res = listener.accept() => {
                if let Ok((stream, _)) = res {
                    let _ = stream.set_nodelay(true);
                    let st = Arc::clone(&store);
                    tokio::spawn(async move {
                        let _ = handle_http_conn(stream, st).await;
                    });
                }
            }
        }
    }
    Ok(())
}

#[inline]
fn trim_ascii_bytes(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &b[start..end]
}

#[inline]
fn is_json_object(b: &[u8]) -> bool {
    let t = trim_ascii_bytes(b);
    t.starts_with(b"{") && t.ends_with(b"}")
}

async fn write_raw_json_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    payload: &[u8],
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let header = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await
}

async fn write_json_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    body: &Value,
    keep_alive: bool,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap_or_default();
    write_raw_json_response(stream, status_code, reason, &payload, keep_alive).await
}

async fn write_text_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    body: &str,
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let header = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await
}

async fn handle_http_conn(stream: TcpStream, store: Arc<Store>) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let mut hline = String::new();

    loop {
        req_line.clear();
        if reader.read_line(&mut req_line).await? == 0 {
            return Ok(());
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return Ok(());
        }
        let method = parts[0].to_string();
        let raw_target = parts[1].to_string();
        let is_http_10 = parts
            .get(2)
            .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.0"));

        let mut content_len = 0usize;
        let mut keep_alive = !is_http_10;
        loop {
            hline.clear();
            let n = reader.read_line(&mut hline).await?;
            if n == 0 || hline == "\r\n" || hline == "\n" {
                break;
            }
            if let Some((k, v)) = hline.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("content-length") {
                    content_len = val.parse::<usize>().unwrap_or(0);
                } else if key.eq_ignore_ascii_case("connection") {
                    if val.to_ascii_lowercase().contains("close") {
                        keep_alive = false;
                    } else if val.to_ascii_lowercase().contains("keep-alive") {
                        keep_alive = true;
                    }
                }
            }
        }

        let mut body_bytes = vec![0u8; content_len.min(16 * 1024 * 1024)];
        if !body_bytes.is_empty() {
            reader.read_exact(&mut body_bytes).await?;
        }

        let (path, qs) = raw_target.split_once('?').unwrap_or((&raw_target, ""));
        let query = parse_query(qs);

        // Health & Discovery endpoints
        let mut handled_discovery = true;
        match (method.as_str(), path) {
            ("GET", "/healthz" | "/livez" | "/readyz") => {
                write_text_response(reader.get_mut(), 200, "OK", "ok", keep_alive).await?;
            }
            ("GET", "/version") => {
                let v = json!({
                    "major": "1",
                    "minor": "38",
                    "gitVersion": "v1.38.0-tachyk",
                    "platform": format!("linux/{}", std::env::consts::ARCH)
                });
                write_json_response(reader.get_mut(), 200, "OK", &v, keep_alive).await?;
            }
            ("GET", "/api") => {
                let v = json!({
                    "kind": "APIVersions",
                    "versions": ["v1"],
                    "serverAddressByClientCIDRs": []
                });
                write_json_response(reader.get_mut(), 200, "OK", &v, keep_alive).await?;
            }
            ("GET", "/api/v1") => {
                let v = json!({
                    "kind": "APIResourceList",
                    "groupVersion": "v1",
                    "resources": [
                        { "name": "namespaces", "namespaced": false, "kind": "Namespace", "verbs": ["get","list","watch","create","update","patch","delete"] },
                        { "name": "nodes", "namespaced": false, "kind": "Node", "verbs": ["get","list","watch","create","update","patch","delete"] },
                        { "name": "pods", "namespaced": true, "kind": "Pod", "verbs": ["get","list","watch","create","update","patch","delete"] },
                        { "name": "services", "namespaced": true, "kind": "Service", "verbs": ["get","list","watch","create","update","patch","delete"] },
                        { "name": "configmaps", "namespaced": true, "kind": "ConfigMap", "verbs": ["get","list","watch","create","update","patch","delete"] },
                        { "name": "secrets", "namespaced": true, "kind": "Secret", "verbs": ["get","list","watch","create","update","patch","delete"] }
                    ]
                });
                write_json_response(reader.get_mut(), 200, "OK", &v, keep_alive).await?;
            }
            ("GET", "/apis") => {
                let v = json!({
                    "kind": "APIGroupList",
                    "apiVersion": "v1",
                    "groups": [{
                        "name": "apps",
                        "versions": [{ "groupVersion": "apps/v1", "version": "v1" }],
                        "preferredVersion": { "groupVersion": "apps/v1", "version": "v1" }
                    }]
                });
                write_json_response(reader.get_mut(), 200, "OK", &v, keep_alive).await?;
            }
            ("GET", "/apis/apps/v1") => {
                let v = json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "apps/v1",
                    "resources": [
                        { "name": "deployments", "namespaced": true, "kind": "Deployment", "verbs": ["get","list","watch","create","update","patch","delete"] }
                    ]
                });
                write_json_response(reader.get_mut(), 200, "OK", &v, keep_alive).await?;
            }
            ("GET", "/openapi/v2") => {
                let v = json!({
                    "swagger": "2.0",
                    "info": { "title": "tachyk Kubernetes API Shim", "version": "v1.38.0-tachyk" },
                    "paths": {}
                });
                write_json_response(reader.get_mut(), 200, "OK", &v, keep_alive).await?;
            }
            _ => {
                handled_discovery = false;
            }
        }
        if handled_discovery {
            if !keep_alive {
                return Ok(());
            }
            continue;
        }

        let Some(route) = parse_resource_route(path) else {
            let err = k8s_status_error(404, "NotFound", &format!("path not found: {path}"));
            write_json_response(reader.get_mut(), 404, "Not Found", &err, keep_alive).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        };
        let Some(meta) = lookup_resource(route.group, route.plural) else {
            let err = k8s_status_error(
                404,
                "NotFound",
                &format!("unsupported resource {}/{}", route.group, route.plural),
            );
            write_json_response(reader.get_mut(), 404, "Not Found", &err, keep_alive).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        };

        // Streaming Watch (GET ...?watch=true) always owns the connection until close.
        if method == "GET" && query.get("watch").is_some_and(|w| w == "true" || w == "1") {
            let prefix = storage_prefix(route.group, route.plural, route.namespace);
            let selector = query.get("labelSelector").cloned().unwrap_or_default();
            let mut watch = store.watch(prefix.into_bytes());
            let stream = reader.get_mut();
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            stream.write_all(hdr.as_bytes()).await?;
            stream.flush().await?;
            let mut line = Vec::with_capacity(512);
            while let Ok(ev) = watch.recv().await {
                line.clear();
                match ev.kind {
                    WatchEventKind::Put => {
                        let Some(raw) = ev.value.as_deref() else {
                            continue;
                        };
                        let trimmed = trim_ascii_bytes(raw);
                        if !is_json_object(trimmed) {
                            continue;
                        }
                        if !selector.is_empty() {
                            let Ok(obj) = serde_json::from_slice::<Value>(trimmed) else {
                                continue;
                            };
                            if !matches_label_selector(&obj, &selector) {
                                continue;
                            }
                        }
                        line.extend_from_slice(br#"{"type":"MODIFIED","object":"#);
                        line.extend_from_slice(trimmed);
                        line.extend_from_slice(b"}\n");
                    }
                    WatchEventKind::Delete => {
                        let key_str = String::from_utf8_lossy(&ev.key);
                        let name = key_str.rsplit('/').next().unwrap_or("");
                        let del = json!({
                            "type": "DELETED",
                            "object": {
                                "apiVersion": meta.api_version,
                                "kind": meta.kind,
                                "metadata": { "name": name }
                            }
                        });
                        line = serde_json::to_vec(&del).unwrap_or_default();
                        line.push(b'\n');
                    }
                }
                let chunk_hdr = format!("{:x}\r\n", line.len());
                if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                    || stream.write_all(&line).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                    || stream.flush().await.is_err()
                {
                    break;
                }
            }
            return Ok(());
        }

        match (method.as_str(), route.name) {
            ("GET", None) => {
                let prefix = storage_prefix(route.group, route.plural, route.namespace);
                let selector = query.get("labelSelector").map(String::as_str).unwrap_or("");
                let entries = store.list_prefix(prefix.as_bytes());
                let rev = store.status().revision;
                let approx_len = 128 + entries.iter().map(|e| e.value.len() + 1).sum::<usize>();
                let mut buf = Vec::with_capacity(approx_len);
                buf.extend_from_slice(br#"{"apiVersion":""#);
                buf.extend_from_slice(meta.api_version.as_bytes());
                buf.extend_from_slice(br#"","kind":""#);
                buf.extend_from_slice(meta.list_kind.as_bytes());
                buf.extend_from_slice(br#"","metadata":{"resourceVersion":""#);
                buf.extend_from_slice(rev.to_string().as_bytes());
                buf.extend_from_slice(br#""},"items":["#);
                let mut first = true;
                if selector.is_empty() {
                    for e in &entries {
                        let raw = trim_ascii_bytes(&e.value);
                        if is_json_object(raw) {
                            if !first {
                                buf.push(b',');
                            }
                            first = false;
                            buf.extend_from_slice(raw);
                        }
                    }
                } else {
                    for e in &entries {
                        let raw = trim_ascii_bytes(&e.value);
                        if let Ok(obj) = serde_json::from_slice::<Value>(raw)
                            && matches_label_selector(&obj, selector)
                        {
                            if !first {
                                buf.push(b',');
                            }
                            first = false;
                            buf.extend_from_slice(raw);
                        }
                    }
                }
                buf.extend_from_slice(b"]}");
                write_raw_json_response(reader.get_mut(), 200, "OK", &buf, keep_alive).await?;
            }
            ("GET", Some(name)) => {
                let ns = if meta.namespaced {
                    route.namespace
                } else {
                    None
                };
                let key = storage_key(route.group, route.plural, ns, name);
                match store.get(key.as_bytes()) {
                    Some(e) => {
                        let raw = trim_ascii_bytes(&e.value);
                        if is_json_object(raw) {
                            write_raw_json_response(reader.get_mut(), 200, "OK", raw, keep_alive)
                                .await?;
                        } else {
                            write_raw_json_response(
                                reader.get_mut(),
                                200,
                                "OK",
                                b"null",
                                keep_alive,
                            )
                            .await?;
                        }
                    }
                    None => {
                        let err = k8s_status_error(
                            404,
                            "NotFound",
                            &format!("{} \"{name}\" not found", route.plural),
                        );
                        write_json_response(reader.get_mut(), 404, "Not Found", &err, keep_alive)
                            .await?;
                    }
                }
            }
            ("POST", None) => {
                let mut obj: Value = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = k8s_status_error(400, "BadRequest", &e.to_string());
                        write_json_response(reader.get_mut(), 400, "Bad Request", &err, keep_alive)
                            .await?;
                        if !keep_alive {
                            return Ok(());
                        }
                        continue;
                    }
                };
                let name = obj
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if name.is_empty() {
                    let err = k8s_status_error(400, "BadRequest", "metadata.name is required");
                    write_json_response(reader.get_mut(), 400, "Bad Request", &err, keep_alive)
                        .await?;
                    if !keep_alive {
                        return Ok(());
                    }
                    continue;
                }
                let ns = if meta.namespaced {
                    Some(route.namespace.unwrap_or("default"))
                } else {
                    None
                };
                let key = storage_key(route.group, route.plural, ns, &name);
                if store.get(key.as_bytes()).is_some() {
                    let err = k8s_status_error(
                        409,
                        "AlreadyExists",
                        &format!("{} \"{name}\" already exists", route.plural),
                    );
                    write_json_response(reader.get_mut(), 409, "Conflict", &err, keep_alive)
                        .await?;
                    if !keep_alive {
                        return Ok(());
                    }
                    continue;
                }
                enrich_object(&mut obj, &meta, ns, &name, store.status().revision + 1);
                let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                if let Ok(rec) = store.put(key.into_bytes(), encoded) {
                    set_resource_version(&mut obj, rec.revision);
                }
                write_json_response(reader.get_mut(), 201, "Created", &obj, keep_alive).await?;
            }
            ("PUT", Some(name)) => {
                let mut obj: Value = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = k8s_status_error(400, "BadRequest", &e.to_string());
                        write_json_response(reader.get_mut(), 400, "Bad Request", &err, keep_alive)
                            .await?;
                        if !keep_alive {
                            return Ok(());
                        }
                        continue;
                    }
                };
                let ns = if meta.namespaced {
                    route.namespace
                } else {
                    None
                };
                let key = storage_key(route.group, route.plural, ns, name);
                enrich_object(&mut obj, &meta, ns, name, store.status().revision + 1);
                let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                if let Ok(rec) = store.put(key.into_bytes(), encoded) {
                    set_resource_version(&mut obj, rec.revision);
                }
                write_json_response(reader.get_mut(), 200, "OK", &obj, keep_alive).await?;
            }
            ("PATCH", Some(name)) => {
                let patch: Value = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = k8s_status_error(400, "BadRequest", &e.to_string());
                        write_json_response(reader.get_mut(), 400, "Bad Request", &err, keep_alive)
                            .await?;
                        if !keep_alive {
                            return Ok(());
                        }
                        continue;
                    }
                };
                let ns = if meta.namespaced {
                    route.namespace
                } else {
                    None
                };
                let key = storage_key(route.group, route.plural, ns, name);
                let Some(existing) = store.get(key.as_bytes()) else {
                    let err = k8s_status_error(
                        404,
                        "NotFound",
                        &format!("{} \"{name}\" not found", route.plural),
                    );
                    write_json_response(reader.get_mut(), 404, "Not Found", &err, keep_alive)
                        .await?;
                    if !keep_alive {
                        return Ok(());
                    }
                    continue;
                };
                let mut obj: Value = serde_json::from_slice(&existing.value).unwrap_or(json!({}));
                merge_json(&mut obj, &patch);
                enrich_object(&mut obj, &meta, ns, name, store.status().revision + 1);
                let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                if let Ok(rec) = store.put(key.into_bytes(), encoded) {
                    set_resource_version(&mut obj, rec.revision);
                }
                write_json_response(reader.get_mut(), 200, "OK", &obj, keep_alive).await?;
            }
            ("DELETE", Some(name)) => {
                let ns = if meta.namespaced {
                    route.namespace
                } else {
                    None
                };
                let key = storage_key(route.group, route.plural, ns, name);
                match store.delete(key.as_bytes()) {
                    Ok(Some(_)) => {
                        let status = json!({
                            "kind": "Status",
                            "apiVersion": "v1",
                            "metadata": {},
                            "status": "Success",
                            "details": { "name": name, "kind": route.plural }
                        });
                        write_json_response(reader.get_mut(), 200, "OK", &status, keep_alive)
                            .await?;
                    }
                    _ => {
                        let err = k8s_status_error(
                            404,
                            "NotFound",
                            &format!("{} \"{name}\" not found", route.plural),
                        );
                        write_json_response(reader.get_mut(), 404, "Not Found", &err, keep_alive)
                            .await?;
                    }
                }
            }
            _ => {
                let err = k8s_status_error(405, "MethodNotAllowed", "method not allowed");
                write_json_response(
                    reader.get_mut(),
                    405,
                    "Method Not Allowed",
                    &err,
                    keep_alive,
                )
                .await?;
            }
        }

        if !keep_alive {
            return Ok(());
        }
    }
}
fn enrich_object(obj: &mut Value, meta: &ResourceMeta, ns: Option<&str>, name: &str, rev: u64) {
    if let Some(root) = obj.as_object_mut() {
        root.entry("apiVersion".to_string())
            .or_insert_with(|| Value::String(meta.api_version.to_string()));
        root.entry("kind".to_string())
            .or_insert_with(|| Value::String(meta.kind.to_string()));
        let md = root
            .entry("metadata".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(m) = md.as_object_mut() {
            m.insert("name".to_string(), Value::String(name.to_string()));
            if let Some(n) = ns {
                m.insert("namespace".to_string(), Value::String(n.to_string()));
            }
            m.entry("uid".to_string())
                .or_insert_with(|| Value::String(next_uid()));
            m.entry("creationTimestamp".to_string())
                .or_insert_with(|| Value::String(rfc3339_now()));
            m.insert(
                "resourceVersion".to_string(),
                Value::String(rev.to_string()),
            );
        }
    }
}

fn set_resource_version(obj: &mut Value, rev: u64) {
    if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert(
            "resourceVersion".to_string(),
            Value::String(rev.to_string()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tachyk_store::StoreConfig;
    use tempfile::TempDir;
    use tokio::sync::oneshot;

    async fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1
Host: localhost
Content-Type: application/json
Content-Length: {}
Connection: close

{payload}",
            payload.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        let (head, b) = resp
            .split_once("\r\n\r\n")
            .or_else(|| resp.split_once("\n\n"))
            .unwrap();
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, b.to_string())
    }

    #[tokio::test]
    async fn k8s_http_shim_discovery_crud_helm_labels_and_watch() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Discovery & health
        let (c, b) = http_req(addr, "GET", "/version", None).await;
        assert_eq!(c, 200);
        assert!(b.contains("v1.38.0-tachyk"));
        let (c, b) = http_req(addr, "GET", "/readyz", None).await;
        assert_eq!(c, 200);
        assert_eq!(b, "ok");
        let (c, _) = http_req(addr, "GET", "/api/v1", None).await;
        assert_eq!(c, 200);
        let (c, _) = http_req(addr, "GET", "/apis/apps/v1", None).await;
        assert_eq!(c, 200);

        // 2. CRUD + 409 conflict + Helm v3 secret labelSelector
        let secret_body = r#"{"metadata":{"name":"sh.helm.release.v1.demo.v1","labels":{"owner":"helm","name":"demo"}},"type":"helm.sh/release.v1","data":{"release":"ZGF0YQ=="}}"#;
        let (c, b) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/secrets",
            Some(secret_body),
        )
        .await;
        assert_eq!(c, 201);
        assert!(b.contains("resourceVersion"));
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/secrets",
            Some(secret_body),
        )
        .await;
        assert_eq!(c, 409);

        let other_secret =
            r#"{"metadata":{"name":"plain-sec","labels":{"owner":"app"}},"data":{}}"#;
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/secrets",
            Some(other_secret),
        )
        .await;
        assert_eq!(c, 201);

        let (c, b) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/secrets?labelSelector=owner%3Dhelm",
            None,
        )
        .await;
        assert_eq!(c, 200);
        let list: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(list["items"].as_array().unwrap().len(), 1);
        assert_eq!(
            list["items"][0]["metadata"]["name"],
            "sh.helm.release.v1.demo.v1"
        );

        // 3. PATCH & DELETE
        let (c, b) = http_req(
            addr,
            "PATCH",
            "/api/v1/namespaces/default/secrets/plain-sec",
            Some(r#"{"metadata":{"labels":{"patched":"yes"}}}"#),
        )
        .await;
        assert_eq!(c, 200);
        assert!(b.contains(r#""patched":"yes""#));

        // 4. Watch streaming
        let mut ws = TcpStream::connect(addr).await.unwrap();
        ws.write_all(
            b"GET /api/v1/namespaces/default/configmaps?watch=true HTTP/1.1
Host: localhost

",
        )
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"watch-cm"},"data":{"k":"v"}}"#),
        )
        .await;
        assert_eq!(c, 201);
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let chunk = String::from_utf8_lossy(&buf[..n]);
        assert!(
            chunk.contains("watch-cm"),
            "watch stream must emit created configmap: {chunk}"
        );

        let (c, _) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/secrets/plain-sec",
            None,
        )
        .await;
        assert_eq!(c, 200);
        let (c, _) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/secrets/plain-sec",
            None,
        )
        .await;
        assert_eq!(c, 404);

        let _ = tx.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn k8s_http_shim_keep_alive_and_raw_json_passthrough() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(&mut stream);

        async fn send_and_read(
            reader: &mut BufReader<&mut TcpStream>,
            req: &str,
        ) -> (u16, String, String) {
            reader.get_mut().write_all(req.as_bytes()).await.unwrap();
            let mut status_line = String::new();
            reader.read_line(&mut status_line).await.unwrap();
            let code: u16 = status_line
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let mut cl = 0usize;
            let mut conn = String::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).await.unwrap();
                if h == "\r\n" || h == "\n" {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        cl = v.trim().parse().unwrap();
                    } else if k.trim().eq_ignore_ascii_case("connection") {
                        conn = v.trim().to_string();
                    }
                }
            }
            let mut body = vec![0u8; cl];
            reader.read_exact(&mut body).await.unwrap();
            (code, conn, String::from_utf8(body).unwrap())
        }

        let body = r#"{"metadata":{"name":"ka-cm"},"data":{"a":"1"}}"#;
        let post_req = format!(
            "POST /api/v1/namespaces/default/configmaps HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (code, conn, _) = send_and_read(&mut reader, &post_req).await;
        assert_eq!(code, 201);
        assert_eq!(conn, "keep-alive");

        // Reuse the same TCP connection for GET and unfiltered LIST.
        let (code, conn, got) = send_and_read(
            &mut reader,
            "GET /api/v1/namespaces/default/configmaps/ka-cm HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(conn, "keep-alive");
        let got_v: Value = serde_json::from_str(&got).unwrap();
        assert_eq!(got_v["metadata"]["name"], "ka-cm");

        let (code, conn, list_body) = send_and_read(
            &mut reader,
            "GET /api/v1/namespaces/default/configmaps HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(conn, "close");
        let list_v: Value = serde_json::from_str(&list_body).unwrap();
        assert_eq!(list_v["items"].as_array().unwrap().len(), 1);
        assert_eq!(list_v["items"][0]["metadata"]["name"], "ka-cm");

        let _ = tx.send(());
        let _ = srv.await;
    }
}
