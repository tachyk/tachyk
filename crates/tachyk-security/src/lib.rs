pub mod audit;
pub mod certs;
pub mod encryption;
pub mod fips;
pub mod ktls;
pub mod oidc;
pub mod rbac;
pub mod rotation;
pub mod spiffe;

pub use audit::AuditLogger;
pub use certs::{
    ClusterTlsBundle, GeneratedPodCertKeypair, IssuedPodCertificate, SecurityError,
    build_ca_client_tls_config, build_ca_mtls_client_tls_config, build_client_tls_config,
    build_optional_mtls_server_tls_config, build_server_tls_config, extract_cn_from_der,
    generate_cluster_tls_bundle, generate_pod_certificate_keypair, generate_root_ca_pem,
    init_cluster_certs, install_default_crypto_provider, issue_client_cert,
    issue_pod_certificate_pem,
};
pub use encryption::{
    CipherSuite, DEFAULT_SECRETS_PREFIX, ENVELOPE_PREFIX, EncryptionConfigFile, EncryptionError,
    EnvelopeHeader, KmsProvider, KmsStatus, KmsV2UnixSocketConfig, KmsV2UnixSocketProvider,
    LocalKekProvider, SecretKeyBytes, SecretsEncryptor, generate_random_key, load_key_file,
    write_key_file_0600,
};
pub use fips::{
    FIPS_COMPILED, FIPS_MODULE_COMPILED, FipsStatus, active_crypto_provider,
    active_protocol_versions, check_algorithm_allowed, check_algorithm_fips_strict,
    fips_crypto_provider, fips_status, validate_fips_startup,
};
pub use ktls::{
    AcceptedTlsStream, CorkStream, KtlsCapabilities, KtlsComponent, KtlsMetricsSnapshot, KtlsMode,
    MaybeKtlsClientStream, MaybeKtlsServerStream, accept_maybe_ktls, connect_maybe_ktls,
    metrics_snapshot as ktls_metrics_snapshot, prepare_client_config_for_ktls,
    prepare_server_config_for_ktls, render_prometheus_metrics as render_ktls_prometheus_metrics,
};
pub use oidc::{
    DEFAULT_CLOCK_SKEW_SECS, DEFAULT_JWKS_CACHE_TTL, DEFAULT_JWKS_MIN_REFRESH_INTERVAL,
    OidcAuthenticator, OidcConfig, OidcError, OidcIdentity,
};
pub use rbac::{PolicyRule, RbacEngine, Role, RoleBinding, Verb};
pub use rotation::{
    AutoRenewConfig, CertRotator, ReloadableCertResolver, build_reloadable_client_tls_config,
    build_reloadable_server_tls_config,
};

pub use spiffe::{
    AUTO_SPIFFE_VOLUME_NAME, DEFAULT_SPIFFE_SVID_TTL_SECS, DEFAULT_SPIFFE_TRUST_DOMAIN, JwtSvid,
    JwtSvidClaims, ProjectedSvidMount, SPIFFE_ANNOTATION_KEY, SPIFFE_MOUNT_PATH, SpiffeCa,
    SpiffeConfig, SpiffeError, SpiffeId, SpiffeMetrics, SpiffeMountManager, SpiffeTrustBundle,
    X509Svid, build_spiffe_mtls_client_config, build_spiffe_mtls_server_config,
    extract_spiffe_id_from_der, parse_spiffe_duration, validate_trust_domain,
    verify_jwt_svid_against_bundle, verify_peer_spiffe_id,
};
