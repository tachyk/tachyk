use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cert generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("TLS config error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("client verifier error: {0}")]
    Verifier(String),
    #[error("missing private key in PEM file")]
    MissingKey,
    #[error("missing certificate in PEM file")]
    MissingCert,
    #[error("PEM decode error: {0}")]
    Pem(String),
    #[error("FIPS 140-3 policy violation: {0}")]
    FipsPolicyViolation(String),
    #[error("CA rotation error: {0}")]
    CaRotation(String),
}

/// Generates a standalone self-signed cluster Root CA certificate in PEM format.
pub fn generate_root_ca_pem() -> Result<String, SecurityError> {
    let ca_params = build_ca_params();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    Ok(ca_cert.pem())
}

/// Self-contained cluster Root CA PEM and leaf server TLS configuration.
#[derive(Clone)]
pub struct ClusterTlsBundle {
    pub ca_cert_pem: String,
    pub server_config: Arc<ServerConfig>,
    pub front_proxy_client_cert_pem: String,
    pub front_proxy_client_key_pem: String,
}

fn detect_host_ip() -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        None
    } else {
        Some(ip)
    }
}

/// Generates a self-signed cluster Root CA and a leaf server certificate signed by that CA
/// with SANs covering loopback, `10.96.0.1`, `kubernetes.default.svc.cluster.local`,
/// any non-unspecified `extra_ips`, and the detected primary host IP.
pub fn generate_cluster_tls_bundle(
    extra_ips: &[IpAddr],
) -> Result<ClusterTlsBundle, SecurityError> {
    let ca_params = build_ca_params();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_cert_pem = ca_cert.pem();

    let mut srv_params = CertificateParams::default();
    // Python 3.13+ and other strict verifiers reject chains whose leaf lacks the
    // Authority Key Identifier extension (RFC 5280 section 4.2.1.1).
    srv_params.use_authority_key_identifier_extension = true;
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, "kube-apiserver");
    srv_params.distinguished_name = srv_dn;

    let mut sans = vec![
        SanType::DnsName("localhost".try_into()?),
        SanType::DnsName("kubernetes".try_into()?),
        SanType::DnsName("kubernetes.default".try_into()?),
        SanType::DnsName("kubernetes.default.svc".try_into()?),
        SanType::DnsName("kubernetes.default.svc.cluster.local".try_into()?),
    ];
    let mut ips = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
    ];
    if let Some(host_ip) = detect_host_ip()
        && !ips.contains(&host_ip)
    {
        ips.push(host_ip);
    }
    for &ip in extra_ips {
        if !ip.is_unspecified() && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    for ip in ips {
        sans.push(SanType::IpAddress(ip));
    }
    srv_params.subject_alt_names = sans;
    srv_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let srv_cert = srv_params.signed_by(&srv_key, &Issuer::from_params(&ca_params, &ca_key))?;

    let cert_chain = vec![srv_cert.der().clone()];
    let key_der =
        PrivateKeyDer::try_from(srv_key.serialize_der()).map_err(|_| SecurityError::MissingKey)?;

    let provider = aws_lc_rs_provider();
    let mut cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(crate::fips::active_protocol_versions())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            crate::secret_signing::certified_key(&provider, cert_chain, key_der)?,
        )));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let mut fp_params = CertificateParams::default();
    // Python 3.13+ and other strict verifiers reject chains whose leaf lacks the
    // Authority Key Identifier extension (RFC 5280 section 4.2.1.1).
    fp_params.use_authority_key_identifier_extension = true;
    let mut fp_dn = DistinguishedName::new();
    fp_dn.push(DnType::CommonName, "front-proxy-client");
    fp_params.distinguished_name = fp_dn;
    fp_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    fp_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let fp_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let fp_cert = fp_params.signed_by(&fp_key, &Issuer::from_params(&ca_params, &ca_key))?;

    Ok(ClusterTlsBundle {
        ca_cert_pem,
        server_config: Arc::new(cfg),
        front_proxy_client_cert_pem: fp_cert.pem(),
        front_proxy_client_key_pem: fp_key.serialize_pem(),
    })
}

/// Builds a TLS `ClientConfig` trusting only the PEM-encoded CA certificates in `ca_pem`.
pub fn build_ca_client_tls_config(ca_pem: &str) -> Result<Arc<ClientConfig>, SecurityError> {
    let ca_certs = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem_error)?;
    if ca_certs.is_empty() {
        return Err(SecurityError::MissingCert);
    }
    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots.add(c)?;
    }
    let provider = aws_lc_rs_provider();
    let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(crate::fips::active_protocol_versions())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Builds a TLS mTLS `ClientConfig` trusting `ca_pem` and presenting the PEM-encoded client
/// certificate and private key.
pub fn build_ca_mtls_client_tls_config(
    ca_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>, SecurityError> {
    let ca_certs = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem_error)?;
    if ca_certs.is_empty() {
        return Err(SecurityError::MissingCert);
    }
    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots.add(c)?;
    }

    let client_certs = CertificateDer::pem_slice_iter(client_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem_error)?;
    if client_certs.is_empty() {
        return Err(SecurityError::MissingCert);
    }
    let client_key = match PrivateKeyDer::from_pem_slice(client_key_pem.as_bytes()) {
        Ok(key) => key,
        Err(rustls::pki_types::pem::Error::NoItemsFound) => return Err(SecurityError::MissingKey),
        Err(e) => return Err(pem_error(e)),
    };

    let provider = aws_lc_rs_provider();
    let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(crate::fips::active_protocol_versions())?
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            crate::secret_signing::certified_key(&provider, client_certs, client_key)?,
        )));
    Ok(Arc::new(cfg))
}

/// Writes PKI files atomically with secure Unix permissions, independent of umask.
/// Private keys are created as `0600` before any secret is written.
fn write_pki_file(path: &Path, data: &[u8], private: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut mode = if private { 0o600 } else { 0o644 };
        match fs::symlink_metadata(path) {
            Ok(md) => {
                if !md.file_type().is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("PKI path is not a regular file: {}", path.display()),
                    ));
                }
                // Preserve existing, more restrictive certificate permissions.
                if !private {
                    mode &= md.permissions().mode() & 0o644;
                    mode |= 0o600;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let name = path.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "PKI path has no file name",
            )
        })?;
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(
            ".tmp.{}.{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = path.with_file_name(tmp_name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        let result = (|| {
            let created = file.metadata()?.permissions().mode() & 0o777;
            // Remove any group or other write permissions without widening a restrictive umask.
            let safe = if private { 0o600 } else { created & 0o644 };
            if safe != created {
                file.set_permissions(fs::Permissions::from_mode(safe))?;
            }
            file.write_all(data)?;
            file.sync_all()?;
            fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
    #[cfg(not(unix))]
    {
        let _ = private;
        fs::write(path, data)
    }
}

/// Generates a self-contained cluster PKI in `out_dir` with zero external `openssl` dependency:
/// - `ca.crt` / `ca.key` (Root CA)
/// - `server.crt` / `server.key` (SANs: localhost, tachyk.local, kubernetes, kubernetes.default, kubernetes.default.svc, kubernetes.default.svc.cluster.local, 127.0.0.1, ::1, 10.96.0.1, plus detected host IP)
/// - `admin.crt` / `admin.key` (CN=admin)
/// - `viewer.crt` / `viewer.key` (CN=viewer)
pub fn init_cluster_certs(out_dir: &Path) -> Result<(), SecurityError> {
    init_cluster_certs_with_sans(out_dir, &[], &[])
}

/// Generates a self-contained cluster PKI in `out_dir`, adding any explicit
/// `extra_ips` and `extra_dns` SANs (plus the detected primary host IP) to
/// `server.crt` so strict TLS verification succeeds on advertised node addresses.
pub fn init_cluster_certs_with_sans(
    out_dir: &Path,
    extra_ips: &[IpAddr],
    extra_dns: &[String],
) -> Result<(), SecurityError> {
    fs::create_dir_all(out_dir)?;

    let ca_params = build_ca_params();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    write_pki_file(&out_dir.join("ca.crt"), ca_cert.pem().as_bytes(), false)?;
    write_pki_file(
        &out_dir.join("ca.key"),
        ca_key.serialize_pem().as_bytes(),
        true,
    )?;

    // Server certificate
    let mut srv_params = CertificateParams::default();
    // Python 3.13+ and other strict verifiers reject chains whose leaf lacks the
    // Authority Key Identifier extension (RFC 5280 section 4.2.1.1).
    srv_params.use_authority_key_identifier_extension = true;
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, "tachyk-server");
    srv_params.distinguished_name = srv_dn;
    let mut dns_names: Vec<String> = vec![
        "localhost".to_string(),
        "tachyk.local".to_string(),
        "kubernetes".to_string(),
        "kubernetes.default".to_string(),
        "kubernetes.default.svc".to_string(),
        "kubernetes.default.svc.cluster.local".to_string(),
    ];
    for raw in extra_dns {
        let name = raw.trim();
        if !name.is_empty() && !dns_names.iter().any(|d| d.eq_ignore_ascii_case(name)) {
            dns_names.push(name.to_string());
        }
    }
    let mut ips = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
    ];
    if let Some(host_ip) = detect_host_ip()
        && !ips.contains(&host_ip)
    {
        ips.push(host_ip);
    }
    for &ip in extra_ips {
        if !ip.is_unspecified() && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    let mut sans = Vec::with_capacity(dns_names.len() + ips.len());
    for dns in dns_names {
        sans.push(SanType::DnsName(dns.try_into()?));
    }
    for ip in ips {
        sans.push(SanType::IpAddress(ip));
    }
    srv_params.subject_alt_names = sans;
    srv_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    srv_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let srv_cert = srv_params.signed_by(&srv_key, &Issuer::from_params(&ca_params, &ca_key))?;
    write_pki_file(
        &out_dir.join("server.crt"),
        srv_cert.pem().as_bytes(),
        false,
    )?;
    write_pki_file(
        &out_dir.join("server.key"),
        srv_key.serialize_pem().as_bytes(),
        true,
    )?;

    // Default admin & viewer client certificates
    issue_with_ca(&ca_key, "admin", Some("admin"), out_dir)?;
    issue_with_ca(&ca_key, "viewer", Some("viewer"), out_dir)?;
    Ok(())
}

/// Issues a new client/node certificate signed by the CA in `ca_dir` (`ca.crt` + `ca.key`).
pub fn issue_client_cert(
    ca_dir: &Path,
    cn: &str,
    role: Option<&str>,
    out_dir: &Path,
) -> Result<(), SecurityError> {
    fs::create_dir_all(out_dir)?;
    let ca_key_pem = fs::read_to_string(ca_dir.join("ca.key"))?;
    let ca_key = KeyPair::from_pem(&ca_key_pem)?;
    issue_with_ca(&ca_key, cn, role, out_dir)
}

fn issue_with_ca(
    ca_key: &KeyPair,
    cn: &str,
    role: Option<&str>,
    out_dir: &Path,
) -> Result<(), SecurityError> {
    let mut params = CertificateParams::default();
    // Python 3.13+ and other strict verifiers reject chains whose leaf lacks the
    // Authority Key Identifier extension (RFC 5280 section 4.2.1.1).
    params.use_authority_key_identifier_extension = true;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    if let Some(r) = role {
        dn.push(DnType::OrganizationalUnitName, r);
    }
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_params = build_ca_params();
    let cert = params.signed_by(&key, &Issuer::from_params(&ca_params, ca_key))?;
    write_pki_file(
        &out_dir.join(format!("{cn}.crt")),
        cert.pem().as_bytes(),
        false,
    )?;
    write_pki_file(
        &out_dir.join(format!("{cn}.key")),
        key.serialize_pem().as_bytes(),
        true,
    )?;
    Ok(())
}

fn pem_error(err: rustls::pki_types::pem::Error) -> SecurityError {
    match err {
        rustls::pki_types::pem::Error::Io(e) => SecurityError::Io(e),
        other => SecurityError::Pem(other.to_string()),
    }
}

pub(crate) fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, SecurityError> {
    let pem = fs::read(path)?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem_error)?;
    if certs.is_empty() {
        return Err(SecurityError::MissingCert);
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, SecurityError> {
    let pem = fs::read(path)?;
    match PrivateKeyDer::from_pem_slice(&pem) {
        Ok(key) => Ok(key),
        Err(rustls::pki_types::pem::Error::NoItemsFound) => Err(SecurityError::MissingKey),
        Err(e) => Err(pem_error(e)),
    }
}

/// Builds a strict TLS 1.3 mTLS `ServerConfig` requiring valid client certificates signed by `client_ca_path`.
pub fn build_server_tls_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<Arc<ServerConfig>, SecurityError> {
    let server_certs = load_certs(cert_path)?;
    let server_key = load_key(key_path)?;
    let ca_certs = load_certs(client_ca_path)?;

    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots.add(c)?;
    }

    let provider = aws_lc_rs_provider();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|e| SecurityError::Verifier(e.to_string()))?;

    let cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            crate::secret_signing::certified_key(&provider, server_certs, server_key)?,
        )));
    Ok(Arc::new(cfg))
}

/// Builds a TLS `ServerConfig` with optional client certificate verification (mTLS when a client
/// certificate is presented, and standard server-authenticated TLS when none is presented).
/// Used by local development HTTPS endpoints that serve both `kubectl` (client certs) and
/// `curl --cacert` / readiness probes.
pub fn build_optional_mtls_server_tls_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<Arc<ServerConfig>, SecurityError> {
    let server_certs = load_certs(cert_path)?;
    let server_key = load_key(key_path)?;
    let ca_certs = load_certs(client_ca_path)?;

    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots.add(c)?;
    }

    let provider = aws_lc_rs_provider();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .allow_unauthenticated()
            .build()
            .map_err(|e| SecurityError::Verifier(e.to_string()))?;

    let mut cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(crate::fips::active_protocol_versions())?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            crate::secret_signing::certified_key(&provider, server_certs, server_key)?,
        )));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Builds a strict TLS 1.3 mTLS `ClientConfig` trusting `ca_path` and presenting `client_cert_path`/`client_key_path`.
pub fn build_client_tls_config(
    ca_path: &Path,
    client_cert_path: &Path,
    client_key_path: &Path,
) -> Result<Arc<ClientConfig>, SecurityError> {
    let ca_certs = load_certs(ca_path)?;
    let client_certs = load_certs(client_cert_path)?;
    let client_key = load_key(client_key_path)?;

    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots.add(c)?;
    }

    let provider = aws_lc_rs_provider();
    let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            crate::secret_signing::certified_key(&provider, client_certs, client_key)?,
        )));
    Ok(Arc::new(cfg))
}

/// Extracts the Subject CommonName (OID 2.5.4.3) from a verified X.509 DER certificate.
/// In X.509 TBS certificates, Issuer appears before Subject, so the last valid CN attribute
/// yields the Subject CN cleanly without external ASN.1 crates.
pub fn extract_cn_from_der(der: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (id-at-commonName) in DER: 06 03 55 04 03
    const CN_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut found = None;
    let mut i = 0usize;
    while i + CN_OID.len() + 2 <= der.len() {
        if der[i..i + CN_OID.len()] == CN_OID {
            let tag_pos = i + CN_OID.len();
            let tag = der[tag_pos];
            // UTF8String (0x0C), PrintableString (0x13), IA5String (0x16), TeletexString (0x14)
            if matches!(tag, 0x0C | 0x13 | 0x14 | 0x16) {
                let len = der[tag_pos + 1] as usize;
                if len < 0x80
                    && tag_pos + 2 + len <= der.len()
                    && let Ok(s) = std::str::from_utf8(&der[tag_pos + 2..tag_pos + 2 + len])
                {
                    found = Some(s.to_string());
                }
            }
            i += CN_OID.len();
        } else {
            i += 1;
        }
    }
    found
}

pub(crate) fn build_ca_params() -> CertificateParams {
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "tachyk-ca");
    ca_dn.push(DnType::OrganizationName, "tachyk");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
}

/// Installs the process-wide aws-lc-rs rustls CryptoProvider (idempotent).
pub fn install_default_crypto_provider() {
    let provider = crate::fips::active_crypto_provider();
    let _ = (*provider).clone().install_default();
}

pub(crate) fn aws_lc_rs_provider() -> Arc<rustls::crypto::CryptoProvider> {
    install_default_crypto_provider();
    crate::fips::active_crypto_provider()
}

/// Generated ECDSA P-256 private key and X.509 certificate chain PEM for a projected PodCertificate volume.
#[derive(Debug, Clone)]
pub struct IssuedPodCertificate {
    pub private_key_pem: String,
    pub cert_chain_pem: String,
}

/// Issues an ECDSA P-256 keypair and CA-signed X.509 certificate chain PEM for a PodCertificate volume,
/// honoring `max_expiration_seconds` and optional SPIFFE URI user annotations.
pub fn issue_pod_certificate_pem(
    signer_name: &str,
    namespace: &str,
    pod_name: &str,
    sa_name: &str,
    max_expiration_seconds: u64,
    user_annotations: &std::collections::BTreeMap<String, String>,
) -> Result<IssuedPodCertificate, SecurityError> {
    let ca_params = build_ca_params();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut params = CertificateParams::default();
    // Python 3.13+ and other strict verifiers reject chains whose leaf lacks the
    // Authority Key Identifier extension (RFC 5280 section 4.2.1.1).
    params.use_authority_key_identifier_extension = true;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("{namespace}/{pod_name}"));
    if !signer_name.is_empty() {
        dn.push(DnType::OrganizationName, signer_name);
    }
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];

    let duration_secs = if max_expiration_seconds == 0 {
        86_400
    } else {
        max_expiration_seconds
    };
    let now = std::time::SystemTime::now();
    params.not_before = now.into();
    if let Some(na) = now.checked_add(std::time::Duration::from_secs(duration_secs)) {
        params.not_after = na.into();
    }

    let mut spiffe_uri: Option<String> = None;
    for (k, v) in user_annotations {
        if v.starts_with("spiffe://") {
            spiffe_uri = Some(v.clone());
            break;
        }
        if k.to_ascii_lowercase().contains("spiffe") || k.to_ascii_lowercase().contains("path") {
            let trimmed = v.trim_start_matches('/');
            spiffe_uri = Some(format!("spiffe://cluster.local/{trimmed}"));
            break;
        }
    }
    let uri_str =
        spiffe_uri.unwrap_or_else(|| format!("spiffe://cluster.local/ns/{namespace}/sa/{sa_name}"));
    if let Ok(ia5) = uri_str.as_str().try_into() {
        params.subject_alt_names.push(SanType::URI(ia5));
    }
    if let Ok(dns) = format!("{pod_name}.{namespace}.pod.cluster.local")
        .as_str()
        .try_into()
    {
        params.subject_alt_names.push(SanType::DnsName(dns));
    }

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let leaf_cert = params.signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))?;
    let cert_chain_pem = format!("{}{}", leaf_cert.pem(), ca_cert.pem());
    Ok(IssuedPodCertificate {
        private_key_pem: leaf_key.serialize_pem(),
        cert_chain_pem,
    })
}

/// Generated ECDSA P-256 keypair, PKIX SubjectPublicKeyInfo DER, and ECDSA-SHA256
/// proof-of-possession signature for a `PodCertificateRequest`.
#[derive(Debug, Clone)]
pub struct GeneratedPodCertKeypair {
    pub private_key_pem: String,
    pub pkix_public_key_der: Vec<u8>,
    pub proof_of_possession: Vec<u8>,
}

/// Builds a DER PKCS#10 certificate signing request for `stubPKCS10Request`.
///
/// Kubernetes 1.38 signers read `spec.stubPKCS10Request` and ignore the deprecated
/// `pkixPublicKey` / `proofOfPossession` pair when issuing the certificate.
pub fn pod_certificate_stub_pkcs10(private_key_pem: &str) -> Result<Vec<u8>, SecurityError> {
    let key = KeyPair::from_pem(private_key_pem)?;
    let params = CertificateParams::default();
    let csr = params.serialize_request(&key)?;
    Ok(csr.der().to_vec())
}

/// Generates an ECDSA P-256 keypair and signs `pop_payload` for a `PodCertificateRequest`.
pub fn generate_pod_certificate_keypair(
    pop_payload: &[u8],
) -> Result<GeneratedPodCertKeypair, SecurityError> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let private_key_pem = key.serialize_pem();
    let pkix_public_key_der = key.subject_public_key_info();
    let pkcs8_der = key.serialize_der();
    let signing_key =
        rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(pkcs8_der.into()))
            .map_err(|e| SecurityError::Verifier(format!("ECDSA signing key init failed: {e}")))?;
    let signer = signing_key
        .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or_else(|| SecurityError::Verifier("ECDSA P-256 SHA-256 scheme unavailable".into()))?;
    let proof_of_possession = signer
        .sign(pop_payload)
        .map_err(|e| SecurityError::Verifier(format!("ECDSA PoP sign failed: {e}")))?;
    Ok(GeneratedPodCertKeypair {
        private_key_pem,
        pkix_public_key_der,
        proof_of_possession,
    })
}
#[cfg(all(test, unix))]
mod pki_permission_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn generated_pki_files_have_secure_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("ca.key");
        fs::write(&old, b"old key").unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o666)).unwrap();
        let old_cert = dir.path().join("ca.crt");
        fs::write(&old_cert, b"old cert").unwrap();
        fs::set_permissions(&old_cert, fs::Permissions::from_mode(0o666)).unwrap();

        init_cluster_certs(dir.path()).unwrap();
        issue_client_cert(dir.path(), "extra", Some("viewer"), dir.path()).unwrap();
        for name in ["ca", "server", "admin", "viewer", "extra"] {
            assert_eq!(mode(&dir.path().join(format!("{name}.key"))), 0o600);
            let file_mode = mode(&dir.path().join(format!("{name}.crt")));
            assert_eq!(file_mode & 0o133, 0, "{name}.crt mode {file_mode:o}");
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 10);
    }

    #[test]
    fn generated_pki_files_reject_symlink_targets() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("ca.crt")).unwrap();
        assert!(init_cluster_certs(dir.path()).is_err());
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
    }

    #[test]
    fn init_cluster_certs_with_sans_verifies_advertised_ip_and_rejects_unlisted() {
        use rustls::client::danger::ServerCertVerifier;
        install_default_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let advertise_ip: IpAddr = "49.12.98.185".parse().unwrap();
        let unlisted_ip: IpAddr = "198.51.100.99".parse().unwrap();
        init_cluster_certs_with_sans(
            dir.path(),
            &[
                advertise_ip,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ],
            &["api.example.internal".to_string(), "  ".to_string()],
        )
        .unwrap();

        let ca_certs = load_certs(&dir.path().join("ca.crt")).unwrap();
        let srv_certs = load_certs(&dir.path().join("server.crt")).unwrap();
        let mut roots = RootCertStore::empty();
        for c in ca_certs {
            roots.add(c).unwrap();
        }
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            aws_lc_rs_provider(),
        )
        .build()
        .unwrap();
        let now = rustls::pki_types::UnixTime::now();
        let leaf = &srv_certs[0];
        let inter = &srv_certs[1..];

        let mut expected_names = vec![
            "127.0.0.1".to_string(),
            "10.96.0.1".to_string(),
            "kubernetes.default.svc.cluster.local".to_string(),
            advertise_ip.to_string(),
            "api.example.internal".to_string(),
        ];
        if let Some(host_ip) = detect_host_ip() {
            expected_names.push(host_ip.to_string());
        }
        for name in expected_names {
            let sname = rustls::pki_types::ServerName::try_from(name.clone()).unwrap();
            assert!(
                verifier
                    .verify_server_cert(leaf, inter, &sname, &[], now)
                    .is_ok(),
                "server.crt must strictly verify for SAN {name}"
            );
        }

        let bad = rustls::pki_types::ServerName::try_from(unlisted_ip.to_string()).unwrap();
        assert!(
            verifier
                .verify_server_cert(leaf, inter, &bad, &[], now)
                .is_err(),
            "server.crt must reject unlisted IP {unlisted_ip}"
        );
    }
}
