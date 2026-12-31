pub mod audit;
pub mod ca_rotation;
pub mod certs;
pub mod encryption;
pub mod fips;
pub mod join_tokens;
#[cfg(feature = "kms-pkcs11")]
pub mod kms_pkcs11;
#[cfg(feature = "kms-vault")]
pub mod kms_vault;
pub mod ktls;
pub mod oidc;
pub mod rbac;
pub mod rotation;
pub mod secret_signing;
pub mod spiffe;
pub mod supply_chain;

pub use audit::{
    AuditLogConfig, AuditLogger, AuditPolicyLevel, DEFAULT_AUDIT_MAX_AGE_DAYS,
    DEFAULT_AUDIT_MAX_BACKUPS, DEFAULT_AUDIT_MAX_SIZE_MB,
};
pub use ca_rotation::{
    CA_ROTATION_STALE_SECS, CA_ROTATION_STATE_FILE, CLUSTER_CA_ROTATION_NODES_PREFIX,
    CLUSTER_CA_ROTATION_STATE_KEY, CaCertSummary, CaRotationPhase, CaRotationState,
    CaRotationStatusReport, LocalLeafStatus, NodeCaStatus, cell_ca_rotation_nodes_prefix,
    cell_ca_rotation_state_key, cert_der_sha256_hex, combine_ca_bundles, complete_ca_rotation,
    evaluate_loaded_node_ca_status, evaluate_node_ca_status, inspect_ca_rotation_status,
    load_local_rotation_state, node_ca_status_key, parse_ca_bundle_pem, prepare_ca_rotation,
    reissue_ca_rotation_leafs, remove_ca_from_bundle, save_local_rotation_state, start_ca_rotation,
    verify_leaf_signed_by_ca,
};
pub use certs::{
    ClusterTlsBundle, GeneratedPodCertKeypair, IssuedPodCertificate, SecurityError,
    build_ca_client_tls_config, build_ca_mtls_client_tls_config, build_client_tls_config,
    build_optional_mtls_server_tls_config, build_server_tls_config, extract_cn_from_der,
    generate_cluster_tls_bundle, generate_pod_certificate_keypair, generate_root_ca_pem,
    init_cluster_certs, init_cluster_certs_with_sans, install_default_crypto_provider,
    issue_client_cert, issue_pod_certificate_pem, pod_certificate_stub_pkcs10,
};
pub use encryption::{
    CipherSuite, DEFAULT_AUTO_SECRETS_KEY_FILE, DEFAULT_SECRETS_PREFIX, ENVELOPE_PREFIX,
    EncryptionConfigFile, EncryptionError, EnvelopeHeader, KmsProvider, KmsStatus,
    KmsV2UnixSocketConfig, KmsV2UnixSocketProvider, LocalKekProvider, SecretKeyBytes,
    SecretsEncryptor, generate_random_key, load_key_file, write_key_file_0600,
};
pub use fips::{
    FIPS_COMPILED, FIPS_MODULE_COMPILED, FipsStatus, active_crypto_provider,
    active_protocol_versions, check_algorithm_allowed, check_algorithm_fips_strict,
    fips_crypto_provider, fips_status, validate_fips_startup,
};
pub use join_tokens::{
    ConsumedJoinToken, DEFAULT_JOIN_TOKEN_TTL, IssuedJoinToken, JOIN_TOKEN_PREFIX, JoinTokenError,
    JoinTokenRecord, JoinTokenStore,
};
#[cfg(feature = "kms-pkcs11")]
pub use kms_pkcs11::{
    DynamicPkcs11Backend, Pkcs11Backend, Pkcs11Config, Pkcs11KmsProvider, SoftPkcs11Backend,
};
#[cfg(feature = "kms-vault")]
pub use kms_vault::{VaultTransitConfig, VaultTransitKmsProvider};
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
    AutoRenewConfig, CertRotator, DEFAULT_CLIENT_CERT_RENEW_BEFORE, DEFAULT_CLIENT_CERT_TTL,
    DEFAULT_NODE_CERT_RENEW_BEFORE, DEFAULT_NODE_CERT_TTL, DEFAULT_SERVING_CERT_RENEW_BEFORE,
    DEFAULT_SERVING_CERT_TTL, ReloadableCertResolver, ReloadableClientCertVerifier,
    ReloadableServerCertVerifier, build_reloadable_client_tls_config,
    build_reloadable_optional_mtls_server_tls_config, build_reloadable_server_tls_config,
    serving_auto_renew_if_ca_available,
};

pub use spiffe::{
    AUTO_SPIFFE_VOLUME_NAME, DEFAULT_SPIFFE_SVID_TTL_SECS, DEFAULT_SPIFFE_TRUST_DOMAIN, JwtSvid,
    JwtSvidClaims, ProjectedSvidMount, SPIFFE_ANNOTATION_KEY, SPIFFE_MOUNT_PATH, SpiffeCa,
    SpiffeConfig, SpiffeError, SpiffeId, SpiffeMetrics, SpiffeMountManager, SpiffeTrustBundle,
    X509Svid, build_spiffe_mtls_client_config, build_spiffe_mtls_server_config,
    extract_spiffe_id_from_der, parse_spiffe_duration, validate_trust_domain,
    verify_jwt_svid_against_bundle, verify_peer_spiffe_id,
};

pub use supply_chain::{
    BundleVerificationSummary, DEFAULT_OIDC_ISSUER, DEFAULT_RELEASE_IDENTITY_REGEXP,
    ProvenanceVerificationSummary, SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT_JSON, SupplyChainError,
    SupplyChainVerificationReport, VerifyPolicy, VerifyRequest, compute_sha256,
    release_identity_regexp_for_tag, verify_artifact_supply_chain, verify_sigstore_bundle,
    verify_slsa_provenance,
};
