//! FIPS 140-3 build profile, crypto provider construction, and policy checks.
//!
//! Enabling the `fips` Cargo feature restricts all TLS configurations built by
//! `tachyk-security` to TLS 1.3 with FIPS 140-3 approved AEAD cipher suites
//! (`TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256`) and NIST curves
//! (`SECP256R1`, `SECP384R1`) backed by `aws-lc-rs`.
//!
//! Enabling the optional `fips-module` feature additionally activates the
//! validated AWS-LC FIPS C module (`aws-lc-rs/fips` via `rustls/fips`), which
//! requires `cmake`, `go`, and `bindgen` on the build host.

use crate::certs::SecurityError;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use std::sync::Arc;

/// True when compiled with the `fips` Cargo feature.
pub const FIPS_COMPILED: bool = cfg!(feature = "fips");

/// True when compiled with the `fips-module` Cargo feature (AWS-LC FIPS C module).
pub const FIPS_MODULE_COMPILED: bool = cfg!(feature = "fips-module");

/// Snapshot of the active FIPS 140-3 cryptographic profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FipsStatus {
    pub enabled: bool,
    pub module_active: bool,
    pub provider: &'static str,
    pub min_tls_version: &'static str,
    pub cipher_suites: Vec<&'static str>,
    pub kx_groups: Vec<&'static str>,
}

/// Constructs a `rustls::crypto::CryptoProvider` backed by `aws-lc-rs` restricted
/// strictly to FIPS 140-3 approved TLS 1.3 cipher suites and NIST key-exchange groups.
pub fn fips_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![kx_group::SECP256R1, kx_group::SECP384R1];
    Arc::new(provider)
}

/// Returns the active `CryptoProvider` for the current build profile:
/// `fips_crypto_provider()` when compiled with `--features fips`, or
/// `aws_lc_rs::default_provider()` otherwise.
pub fn active_crypto_provider() -> Arc<CryptoProvider> {
    if FIPS_COMPILED {
        fips_crypto_provider()
    } else {
        Arc::new(aws_lc_rs::default_provider())
    }
}

/// Returns the allowed TLS protocol versions for general TLS builders.
/// When `fips` is active, TLS 1.2 is disabled and only TLS 1.3 is permitted.
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
static TLS13_AND_12: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

pub fn active_protocol_versions() -> &'static [&'static rustls::SupportedProtocolVersion] {
    if FIPS_COMPILED {
        TLS13_ONLY
    } else {
        TLS13_AND_12
    }
}

/// Returns the current FIPS 140-3 runtime/build status.
pub fn fips_status() -> FipsStatus {
    let provider = active_crypto_provider();
    let cipher_suites = provider
        .cipher_suites
        .iter()
        .map(|s| match s.suite() {
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS13_AES_256_GCM_SHA384",
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS13_AES_128_GCM_SHA256",
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => "TLS13_CHACHA20_POLY1305_SHA256",
            _ => "OTHER",
        })
        .collect();
    let kx_groups = provider
        .kx_groups
        .iter()
        .map(|g| match g.name() {
            rustls::NamedGroup::secp256r1 => "SECP256R1",
            rustls::NamedGroup::secp384r1 => "SECP384R1",
            rustls::NamedGroup::X25519 => "X25519",
            _ => "OTHER",
        })
        .collect();

    FipsStatus {
        enabled: FIPS_COMPILED,
        module_active: provider.fips(),
        provider: if FIPS_MODULE_COMPILED {
            "aws-lc-rs-fips"
        } else {
            "aws-lc-rs"
        },
        min_tls_version: if FIPS_COMPILED { "TLS 1.3" } else { "TLS 1.2" },
        cipher_suites,
        kx_groups,
    }
}

/// Validates that the active cryptographic configuration satisfies FIPS 140-3 policy.
///
/// When compiled without `fips`, returns the current `FipsStatus` without error.
/// When compiled with `fips`, verifies that only approved TLS 1.3 AES-GCM suites
/// and NIST P-256/P-384 groups are enabled (and that the C module is active when
/// `fips-module` is compiled).
pub fn validate_fips_startup() -> Result<FipsStatus, SecurityError> {
    let status = fips_status();
    if !FIPS_COMPILED {
        return Ok(status);
    }

    let provider = active_crypto_provider();
    for suite in &provider.cipher_suites {
        match suite.suite() {
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => {}
            other => {
                return Err(SecurityError::FipsPolicyViolation(format!(
                    "non-FIPS cipher suite enabled: {other:?}"
                )));
            }
        }
    }
    for group in &provider.kx_groups {
        match group.name() {
            rustls::NamedGroup::secp256r1 | rustls::NamedGroup::secp384r1 => {}
            other => {
                return Err(SecurityError::FipsPolicyViolation(format!(
                    "non-FIPS key exchange group enabled: {other:?}"
                )));
            }
        }
    }
    if FIPS_MODULE_COMPILED && !provider.fips() {
        return Err(SecurityError::FipsPolicyViolation(
            "fips-module feature enabled but aws-lc-rs FIPS module is not active".into(),
        ));
    }

    Ok(status)
}

/// Checks whether a named cryptographic algorithm or protocol is permitted under
/// the active policy. Always returns `Ok(())` when `fips` is not active, and
/// rejects non-FIPS algorithms (ChaCha20, Poly1305, MD5, SHA-1, RC4, DES/3DES,
/// X25519, TLS 1.0/1.1/1.2) when `fips` mode is compiled.
pub fn check_algorithm_allowed(algorithm: &str) -> Result<(), SecurityError> {
    if !FIPS_COMPILED {
        return Ok(());
    }
    check_algorithm_fips_strict(algorithm)
}

/// Unconditional FIPS 140-3 algorithm policy check (used both at runtime under
/// `--features fips` and in unit tests).
pub fn check_algorithm_fips_strict(algorithm: &str) -> Result<(), SecurityError> {
    let norm = algorithm.trim().to_ascii_lowercase();
    const FORBIDDEN: &[&str] = &[
        "chacha20", "poly1305", "md5", "sha1", "sha-1", "rc4", "des", "3des", "x25519", "tls1.0",
        "tls1.1", "tls1.2", "tls_1_0", "tls_1_1", "tls_1_2",
    ];
    for bad in FORBIDDEN {
        if norm.contains(bad) {
            return Err(SecurityError::FipsPolicyViolation(format!(
                "algorithm '{algorithm}' is prohibited in FIPS 140-3 mode"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::init_cluster_certs;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
    use std::io::{Read, Write};

    #[test]
    fn fips_provider_contains_only_approved_suites_and_groups() {
        let provider = fips_crypto_provider();
        assert_eq!(provider.cipher_suites.len(), 2);
        assert_eq!(
            provider.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(
            provider.cipher_suites[1].suite(),
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
        );
        assert!(
            !provider
                .cipher_suites
                .iter()
                .any(|s| { s.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 })
        );

        assert_eq!(provider.kx_groups.len(), 2);
        assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::secp256r1);
        assert_eq!(provider.kx_groups[1].name(), rustls::NamedGroup::secp384r1);
    }

    #[test]
    fn strict_algorithm_policy_rejects_non_fips() {
        for bad in [
            "TLS13_CHACHA20_POLY1305_SHA256",
            "chacha20-poly1305",
            "MD5",
            "SHA-1",
            "X25519",
            "TLS1.2",
        ] {
            assert!(
                check_algorithm_fips_strict(bad).is_err(),
                "expected {bad} to be rejected"
            );
        }
        for good in [
            "TLS13_AES_256_GCM_SHA384",
            "TLS13_AES_128_GCM_SHA256",
            "AES-256-GCM",
            "SHA-256",
            "SHA-384",
            "SECP256R1",
            "TLS1.3",
        ] {
            assert!(
                check_algorithm_fips_strict(good).is_ok(),
                "expected {good} to be allowed"
            );
        }
    }

    #[test]
    fn startup_validation_and_status_match_feature_flag() {
        let status = validate_fips_startup().expect("startup validation");
        assert_eq!(status.enabled, FIPS_COMPILED);
        if FIPS_COMPILED {
            assert_eq!(status.min_tls_version, "TLS 1.3");
            assert_eq!(
                status.cipher_suites,
                vec!["TLS13_AES_256_GCM_SHA384", "TLS13_AES_128_GCM_SHA256"]
            );
            assert_eq!(status.kx_groups, vec!["SECP256R1", "SECP384R1"]);
            assert!(check_algorithm_allowed("chacha20").is_err());
        } else {
            assert!(check_algorithm_allowed("chacha20").is_ok());
        }
    }

    fn drive_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), rustls::Error> {
        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        for _ in 0..16 {
            c2s.clear();
            let _ = client.write_tls(&mut c2s);
            if !c2s.is_empty() {
                let mut rd = &c2s[..];
                server.read_tls(&mut rd).expect("server read_tls");
                server.process_new_packets()?;
            }
            s2c.clear();
            let _ = server.write_tls(&mut s2c);
            if !s2c.is_empty() {
                let mut rd = &s2c[..];
                client.read_tls(&mut rd).expect("client read_tls");
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn load_pem_certs(path: &std::path::Path) -> Vec<CertificateDer<'static>> {
        let pem = std::fs::read(path).unwrap();
        CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    fn load_pem_key(path: &std::path::Path) -> PrivateKeyDer<'static> {
        let pem = std::fs::read(path).unwrap();
        PrivateKeyDer::from_pem_slice(&pem).unwrap()
    }

    #[test]
    fn fips_tls_handshake_negotiates_approved_suite_and_rejects_chacha20() {
        let dir = tempfile::tempdir().unwrap();
        init_cluster_certs(dir.path()).unwrap();

        let srv_certs = load_pem_certs(&dir.path().join("server.crt"));
        let srv_key = load_pem_key(&dir.path().join("server.key"));
        let ca_certs = load_pem_certs(&dir.path().join("ca.crt"));

        let mut roots = RootCertStore::empty();
        for c in ca_certs {
            roots.add(c).unwrap();
        }

        let fips_provider = fips_crypto_provider();
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&fips_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(srv_certs, srv_key)
                .unwrap(),
        );

        // 1. FIPS client succeeds and negotiates TLS 1.3 + AES-256-GCM-SHA384.
        let fips_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(fips_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let server_name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(fips_client_cfg, server_name.clone()).unwrap();
        let mut server = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
        drive_handshake(&mut client, &mut server).expect("FIPS handshake must succeed");

        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let suite = client.negotiated_cipher_suite().expect("negotiated suite");
        assert_eq!(suite.suite(), rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);

        // Exchange application bytes to verify record layer works cleanly.
        client.writer().write_all(b"ping-fips").unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let mut rd = &wire[..];
        server.read_tls(&mut rd).unwrap();
        server.process_new_packets().unwrap();
        let mut out = [0u8; 9];
        server.reader().read_exact(&mut out).unwrap();
        assert_eq!(&out, b"ping-fips");

        // 2. Non-FIPS ChaCha20-only client MUST be rejected by FIPS server.
        let mut chacha_provider = aws_lc_rs::default_provider();
        chacha_provider.cipher_suites = vec![cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
        let chacha_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(chacha_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let mut bad_client = ClientConnection::new(chacha_client_cfg, server_name).unwrap();
        let mut bad_server = ServerConnection::new(server_cfg).unwrap();
        let res = drive_handshake(&mut bad_client, &mut bad_server);
        assert!(
            res.is_err(),
            "ChaCha20-only client must fail against FIPS server"
        );
    }
}
