//! TLS for the Kubernetes HTTPS listener.
//!
//! Optional client-certificate verification is confined to this module and can
//! only be built together with a configured request authenticator.

use crate::http_shim::HttpAuthConfig;
use rustls::ServerConfig;
use std::path::Path;
use std::sync::Arc;
use tachyk_security::{ReloadableCertResolver, SecurityError};

/// Server TLS for the Kubernetes HTTPS listener.
///
/// Clients may omit a certificate and authenticate with a bearer token, a
/// service-account token, or OIDC. A certificate that is presented is still
/// verified against the configured client CA. This type can only be constructed
/// with a request authenticator, so the listener cannot accept anonymous
/// requests merely because client certificates are optional.
pub struct KubernetesListenerTls {
    server_config: Arc<ServerConfig>,
    resolver: Arc<ReloadableCertResolver>,
}

impl KubernetesListenerTls {
    /// Returns the server TLS configuration for the Kubernetes listener.
    pub fn server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.server_config)
    }

    /// Returns the certificate resolver used for rotation.
    pub fn resolver(&self) -> Arc<ReloadableCertResolver> {
        Arc::clone(&self.resolver)
    }
}

/// Builds Kubernetes HTTPS listener TLS that requests, but does not require, a
/// client certificate.
///
/// `auth` is the RBAC/OIDC request authenticator. The Kubernetes listener
/// rejects requests that present neither a valid token nor a verified client
/// certificate with HTTP 401. The native API listener must keep using strict
/// mutual TLS and must not use this constructor.
pub fn build_kubernetes_listener_tls(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
    auth: &HttpAuthConfig,
) -> Result<KubernetesListenerTls, SecurityError> {
    // The authenticator is required by the type system. Anonymous access is
    // rejected later by request authentication when this config is installed.
    let _required_request_auth = auth;
    let (server_config, resolver) =
        tachyk_security::build_reloadable_optional_mtls_server_tls_config(
            cert_path,
            key_path,
            client_ca_path,
        )?;
    Ok(KubernetesListenerTls {
        server_config,
        resolver,
    })
}
