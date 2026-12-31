//! End-to-end attack regression tests for the Kubernetes HTTPS listener
//! (tachyk serve --k8s-http) when it runs with TLS, a client CA, and RBAC.
//!
//! The listener accepts clients that do not present a client certificate so
//! that in-cluster clients authenticating with a bearer or service-account
//! token can connect. These tests start the real tachyk binary and assert
//! that optional client certificates never weaken authentication:
//!
//! 1. No client certificate and no bearer token: the TLS handshake succeeds,
//!    but every API request returns 401 (no anonymous access). Only the
//!    health endpoints that are unauthenticated by design answer 200.
//! 2. A client certificate signed by a different CA, a self-signed client
//!    certificate, or an expired client certificate is rejected during the
//!    TLS handshake and is never downgraded to an anonymous session.
//! 3. A valid client certificate is authenticated as its subject and is
//!    subject to RBAC (a forbidden request returns 403).
//! 4. A valid bearer token without a client certificate works and is subject
//!    to RBAC; an invalid bearer token returns 401, even with a valid
//!    client certificate.
//! 5. TLS 1.2 and plaintext HTTP are refused on the listener.
//! 6. Spoofed X-Remote-User or Impersonate-User headers without credentials
//!    return 401.
//! 7. The native API listener still rejects clients without a certificate.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

const ADMIN_TOKEN: &str = "gb385-admin-token-3f9a1c";
const VIEWER_TOKEN: &str = "gb385-viewer-token-7b2e4d";
const WAIT: Duration = Duration::from_secs(60);

fn tachyk_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tachyk"))
}

fn free_ports() -> (u16, u16) {
    let a = TcpListener::bind("127.0.0.1:0").unwrap();
    let b = TcpListener::bind("127.0.0.1:0").unwrap();
    (
        a.local_addr().unwrap().port(),
        b.local_addr().unwrap().port(),
    )
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Pki {
    dir: PathBuf,
    foreign: PathBuf,
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Issues a client certificate with openssl, signed by ca_dir (ca.crt, ca.key).
fn issue_with_openssl(ca_dir: &Path, out_dir: &Path, cn: &str, start: &str, end: &str) {
    let key = out_dir.join(format!("{cn}.key"));
    let csr = out_dir.join(format!("{cn}.csr"));
    let crt = out_dir.join(format!("{cn}.crt"));
    let ext = out_dir.join("client.ext");
    std::fs::write(
        &ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();
    openssl(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        key.to_str().unwrap(),
    ]);
    openssl(&[
        "req",
        "-new",
        "-key",
        key.to_str().unwrap(),
        "-subj",
        &format!("/CN={cn}"),
        "-out",
        csr.to_str().unwrap(),
    ]);
    openssl(&[
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        ca_dir.join("ca.crt").to_str().unwrap(),
        "-CAkey",
        ca_dir.join("ca.key").to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        crt.to_str().unwrap(),
        "-not_before",
        start,
        "-not_after",
        end,
        "-extfile",
        ext.to_str().unwrap(),
    ]);
}

fn make_pki(root: &Path) -> Pki {
    let dir = root.join("pki");
    let foreign = root.join("foreign-pki");
    tachyk_security::init_cluster_certs(&dir).unwrap();
    tachyk_security::init_cluster_certs(&foreign).unwrap();

    // Client certificate signed by an unrelated CA, claiming to be admin.
    issue_with_openssl(
        &foreign,
        &foreign,
        "admin",
        "20250101000000Z",
        "20350101000000Z",
    );
    // Expired client certificate signed by the trusted cluster CA.
    issue_with_openssl(
        &dir,
        &dir,
        "expired-admin",
        "20200101000000Z",
        "20200102000000Z",
    );
    // Self-signed client certificate claiming to be admin.
    let self_dir = root.join("selfsigned");
    std::fs::create_dir_all(&self_dir).unwrap();
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-subj",
        "/CN=admin",
        "-days",
        "2",
        "-keyout",
        self_dir.join("admin.key").to_str().unwrap(),
        "-out",
        self_dir.join("admin.crt").to_str().unwrap(),
    ]);
    Pki { dir, foreign }
}

struct Server {
    _guard: ChildGuard,
    native_port: u16,
    k8s_port: u16,
    log: PathBuf,
}

fn start_server(tmp: &Path, pki: &Pki) -> Server {
    let (native_port, k8s_port) = free_ports();
    let log = tmp.join("serve.log");
    let log_file = std::fs::File::create(&log).unwrap();
    let child = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            tmp.join("data").to_str().unwrap(),
            "--tls-cert",
            pki.dir.join("server.crt").to_str().unwrap(),
            "--tls-key",
            pki.dir.join("server.key").to_str().unwrap(),
            "serve",
            "--listen",
            &format!("127.0.0.1:{native_port}"),
            "--k8s-http",
            &format!("127.0.0.1:{k8s_port}"),
            "--tls-client-ca",
            pki.dir.join("ca.crt").to_str().unwrap(),
            "--rbac",
            "--k8s-token",
            &format!("{ADMIN_TOKEN}=admin,{VIEWER_TOKEN}=viewer"),
        ])
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .spawn()
        .unwrap();
    Server {
        _guard: ChildGuard(child),
        native_port,
        k8s_port,
        log,
    }
}

fn root_store(ca: &Path) -> Arc<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    Arc::new(roots)
}

fn client_config(
    ca: &Path,
    identity: Option<(&Path, &Path)>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(root_store(ca));
    match identity {
        Some((cert, key)) => {
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
                .unwrap()
                .map(|c| c.unwrap())
                .collect();
            let key = PrivateKeyDer::from_pem_file(key).unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    body: String,
}

/// Outcome of one TLS connection attempt followed by an HTTP/1.1 request.
#[derive(Debug)]
enum Outcome {
    /// TLS handshake completed and the server answered the HTTP request.
    Http(HttpResponse),
    /// TLS handshake completed, but the connection closed without an HTTP response.
    ClosedAfterHandshake,
    /// TLS handshake failed or the connection was refused before HTTP.
    HandshakeFailed(String),
}

impl Outcome {
    fn is_handshake_failure(&self) -> bool {
        matches!(self, Outcome::HandshakeFailed(reason) if !reason.is_empty())
    }
}

fn connect(port: u16) -> std::io::Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => {
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
                return Ok(s);
            }
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
}

fn parse_http(raw: &[u8]) -> Option<HttpResponse> {
    let text = String::from_utf8_lossy(raw);
    let mut parts = text.splitn(2, "\r\n\r\n");
    let head = parts.next()?;
    let body = parts.next().unwrap_or("").to_string();
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some(HttpResponse { status, body })
}

fn request_bytes(method: &str, path: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.into_bytes()
}

fn tls_request(
    port: u16,
    config: &rustls::ClientConfig,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Outcome {
    let mut sock = connect(port).expect("tcp connect");
    let mut conn = rustls::ClientConnection::new(
        Arc::new(config.clone()),
        ServerName::from(std::net::Ipv4Addr::LOCALHOST),
    )
    .unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    if let Err(e) = tls.conn.complete_io(tls.sock) {
        return Outcome::HandshakeFailed(format!("handshake io: {e}"));
    }
    if tls.conn.is_handshaking() {
        return Outcome::HandshakeFailed("handshake incomplete".into());
    }
    if let Err(e) = tls.write_all(&request_bytes(method, path, headers)) {
        return Outcome::HandshakeFailed(format!("write after handshake: {e}"));
    }
    let _ = tls.flush();
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) => {
                if raw.is_empty() {
                    // A TLS alert (for example certificate required, sent after
                    // the client finished in TLS 1.3) surfaces here.
                    let msg = e.to_string();
                    if msg.contains("alert") || msg.contains("certificate") {
                        return Outcome::HandshakeFailed(msg);
                    }
                    return Outcome::ClosedAfterHandshake;
                }
                break;
            }
        }
    }
    match parse_http(&raw) {
        Some(r) => Outcome::Http(r),
        None => Outcome::ClosedAfterHandshake,
    }
}

fn plaintext_request(
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<Option<HttpResponse>, String> {
    let mut sock = connect(port).map_err(|e| e.to_string())?;
    let _ = sock.write_all(&request_bytes("GET", path, headers));
    let mut raw = Vec::new();
    let _ = sock.read_to_end(&mut raw);
    Ok(parse_http(&raw))
}

fn status_of(outcome: &Outcome) -> Option<u16> {
    match outcome {
        Outcome::Http(r) => Some(r.status),
        _ => None,
    }
}

fn tls13(ca: &Path, identity: Option<(&Path, &Path)>) -> rustls::ClientConfig {
    client_config(ca, identity, &[&rustls::version::TLS13])
}

/// Waits until the Kubernetes HTTPS listener answers the admin token.
fn wait_ready(server: &Server, ca: &Path) {
    let cfg = tls13(ca, None);
    let auth = format!("Bearer {ADMIN_TOKEN}");
    let deadline = Instant::now() + WAIT;
    let mut last = None;
    while Instant::now() < deadline {
        let out = tls_request(
            server.k8s_port,
            &cfg,
            "GET",
            "/api/v1/namespaces",
            &[("Authorization", auth.as_str())],
        );
        if status_of(&out) == Some(200) {
            return;
        }
        last = Some(format!("{out:?}"));
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!(
        "k8s HTTPS listener did not become ready: {last:?}\n{}",
        std::fs::read_to_string(&server.log).unwrap_or_default()
    );
}

const API_PATHS: [&str; 4] = [
    "/api/v1/namespaces",
    "/api/v1/secrets",
    "/api/v1/namespaces/default/secrets",
    "/api/v1/pods",
];

#[test]
fn k8s_https_optional_client_cert_attack_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let pki = make_pki(tmp.path());
    let server = start_server(tmp.path(), &pki);
    let ca = pki.dir.join("ca.crt");
    wait_ready(&server, &ca);
    let k8s = server.k8s_port;

    let no_cert = tls13(&ca, None);
    let admin_cert = tls13(
        &ca,
        Some((&pki.dir.join("admin.crt"), &pki.dir.join("admin.key"))),
    );
    let viewer_cert = tls13(
        &ca,
        Some((&pki.dir.join("viewer.crt"), &pki.dir.join("viewer.key"))),
    );

    // Case 1: no client certificate, no token. Handshake succeeds, API returns 401.
    for path in API_PATHS {
        let out = tls_request(k8s, &no_cert, "GET", path, &[]);
        assert_eq!(
            status_of(&out),
            Some(401),
            "case 1: GET {path} without credentials must return 401, got {out:?}"
        );
    }
    for path in ["/healthz", "/livez", "/readyz"] {
        let out = tls_request(k8s, &no_cert, "GET", path, &[]);
        assert_eq!(
            status_of(&out),
            Some(200),
            "case 1: health endpoint {path} is unauthenticated by design, got {out:?}"
        );
    }
    let out = tls_request(k8s, &no_cert, "GET", "/metrics", &[]);
    assert_eq!(
        status_of(&out),
        Some(401),
        "case 1: /metrics without credentials must return 401, got {out:?}"
    );

    // Case 2: untrusted or expired client certificates are rejected at the handshake.
    let foreign_admin = tls13(
        &ca,
        Some((
            &pki.foreign.join("admin.crt"),
            &pki.foreign.join("admin.key"),
        )),
    );
    let self_signed = tls13(
        &ca,
        Some((
            &tmp.path().join("selfsigned/admin.crt"),
            &tmp.path().join("selfsigned/admin.key"),
        )),
    );
    let expired = tls13(
        &ca,
        Some((
            &pki.dir.join("expired-admin.crt"),
            &pki.dir.join("expired-admin.key"),
        )),
    );
    for (label, cfg) in [
        ("certificate signed by a different CA", &foreign_admin),
        ("self-signed certificate", &self_signed),
        ("expired certificate", &expired),
    ] {
        for path in ["/api/v1/namespaces", "/api/v1/secrets", "/healthz"] {
            let out = tls_request(k8s, cfg, "GET", path, &[]);
            assert!(
                out.is_handshake_failure(),
                "case 2: {label} must be rejected during the TLS handshake for {path}, got {out:?}"
            );
        }
        // Even with a bearer token, an invalid client certificate must not be accepted.
        let auth = format!("Bearer {ADMIN_TOKEN}");
        let out = tls_request(
            k8s,
            cfg,
            "GET",
            "/api/v1/namespaces",
            &[("Authorization", auth.as_str())],
        );
        assert!(
            out.is_handshake_failure(),
            "case 2: {label} with a valid bearer token must still be rejected at the handshake, got {out:?}"
        );
    }

    // Case 3: valid client certificates authenticate as their subject and obey RBAC.
    let out = tls_request(k8s, &admin_cert, "GET", "/api/v1/namespaces", &[]);
    assert_eq!(
        status_of(&out),
        Some(200),
        "case 3: admin client certificate must list namespaces, got {out:?}"
    );
    let out = tls_request(k8s, &viewer_cert, "GET", "/api/v1/namespaces", &[]);
    assert_eq!(
        status_of(&out),
        Some(200),
        "case 3: viewer client certificate must be allowed to list namespaces, got {out:?}"
    );
    let out = tls_request(
        k8s,
        &viewer_cert,
        "DELETE",
        "/api/v1/namespaces/default",
        &[],
    );
    assert_eq!(
        status_of(&out),
        Some(403),
        "case 3: viewer client certificate must be forbidden to delete a namespace, got {out:?}"
    );
    // A certificate whose subject has no RBAC binding is authenticated but unauthorized.
    let unbound_dir = tmp.path().join("unbound");
    tachyk_security::issue_client_cert(&pki.dir, "mallory", None, &unbound_dir).unwrap();
    let unbound = tls13(
        &ca,
        Some((
            &unbound_dir.join("mallory.crt"),
            &unbound_dir.join("mallory.key"),
        )),
    );
    let out = tls_request(k8s, &unbound, "GET", "/api/v1/secrets", &[]);
    assert_eq!(
        status_of(&out),
        Some(403),
        "case 3: client certificate without RBAC binding must get 403, got {out:?}"
    );

    // Case 4: bearer tokens without a client certificate.
    let admin_auth = format!("Bearer {ADMIN_TOKEN}");
    let viewer_auth = format!("Bearer {VIEWER_TOKEN}");
    let out = tls_request(
        k8s,
        &no_cert,
        "GET",
        "/api/v1/namespaces",
        &[("Authorization", admin_auth.as_str())],
    );
    assert_eq!(
        status_of(&out),
        Some(200),
        "case 4: admin bearer token without client certificate must work, got {out:?}"
    );
    let out = tls_request(
        k8s,
        &no_cert,
        "GET",
        "/api/v1/secrets",
        &[("Authorization", viewer_auth.as_str())],
    );
    assert_eq!(
        status_of(&out),
        Some(200),
        "case 4: viewer bearer token without client certificate must be allowed to read, got {out:?}"
    );
    let out = tls_request(
        k8s,
        &no_cert,
        "DELETE",
        "/api/v1/namespaces/default",
        &[("Authorization", viewer_auth.as_str())],
    );
    assert_eq!(
        status_of(&out),
        Some(403),
        "case 4: viewer bearer token must be forbidden to delete a namespace, got {out:?}"
    );
    for headers in [
        vec![("Authorization", "Bearer invalid-token")],
        vec![
            ("Authorization", "Bearer invalid-token"),
            ("X-Remote-User", "admin"),
        ],
    ] {
        let out = tls_request(k8s, &no_cert, "GET", "/api/v1/namespaces", &headers);
        assert_eq!(
            status_of(&out),
            Some(401),
            "case 4: invalid bearer token must return 401, got {out:?}"
        );
    }
    // An invalid bearer token is not rescued by a valid admin client certificate.
    let out = tls_request(
        k8s,
        &admin_cert,
        "GET",
        "/api/v1/namespaces",
        &[("Authorization", "Bearer invalid-token")],
    );
    assert_eq!(
        status_of(&out),
        Some(401),
        "case 4: invalid bearer token must return 401 even with an admin client certificate, got {out:?}"
    );

    // Case 5: TLS 1.2 and plaintext HTTP are refused.
    let tls12 = client_config(&ca, None, &[&rustls::version::TLS12]);
    let out = tls_request(
        k8s,
        &tls12,
        "GET",
        "/api/v1/namespaces",
        &[("Authorization", admin_auth.as_str())],
    );
    assert!(
        out.is_handshake_failure(),
        "case 5: TLS 1.2 must be refused, got {out:?}"
    );
    let tls12_admin = client_config(
        &ca,
        Some((&pki.dir.join("admin.crt"), &pki.dir.join("admin.key"))),
        &[&rustls::version::TLS12],
    );
    let out = tls_request(k8s, &tls12_admin, "GET", "/api/v1/namespaces", &[]);
    assert!(
        out.is_handshake_failure(),
        "case 5: TLS 1.2 with admin client certificate must be refused, got {out:?}"
    );
    match plaintext_request(
        k8s,
        "/api/v1/namespaces",
        &[("Authorization", admin_auth.as_str())],
    ) {
        Ok(None) | Err(_) => {}
        Ok(Some(resp)) => panic!(
            "case 5: plaintext HTTP on the TLS listener must not be served, got HTTP {} {}",
            resp.status, resp.body
        ),
    }

    // Case 6: spoofed identity headers without credentials.
    for headers in [
        vec![("X-Remote-User", "admin")],
        vec![
            ("X-Remote-User", "admin"),
            ("X-Remote-Group", "system:masters"),
        ],
        vec![("Impersonate-User", "admin")],
        vec![
            ("Impersonate-User", "admin"),
            ("Impersonate-Group", "system:masters"),
        ],
    ] {
        for path in ["/api/v1/namespaces", "/api/v1/secrets"] {
            let out = tls_request(k8s, &no_cert, "GET", path, &headers);
            assert_eq!(
                status_of(&out),
                Some(401),
                "case 6: spoofed headers {headers:?} on {path} must return 401, got {out:?}"
            );
        }
    }
    // A viewer cannot impersonate admin.
    let out = tls_request(
        k8s,
        &no_cert,
        "DELETE",
        "/api/v1/namespaces/default",
        &[
            ("Authorization", viewer_auth.as_str()),
            ("Impersonate-User", "admin"),
        ],
    );
    assert_eq!(
        status_of(&out),
        Some(403),
        "case 6: viewer impersonating admin must be forbidden, got {out:?}"
    );

    // Case 7: the native API listener still requires a client certificate.
    let out = tls_request(server.native_port, &no_cert, "GET", "/", &[]);
    assert!(
        out.is_handshake_failure(),
        "case 7: native API listener must reject a client without a certificate, got {out:?}"
    );
    let out = tls_request(server.native_port, &foreign_admin, "GET", "/", &[]);
    assert!(
        out.is_handshake_failure(),
        "case 7: native API listener must reject a client certificate from a different CA, got {out:?}"
    );

    let logs = std::fs::read_to_string(&server.log).unwrap_or_default();
    assert!(
        !logs.contains(ADMIN_TOKEN) && !logs.contains(VIEWER_TOKEN),
        "bearer tokens must never be written to server logs"
    );
}
