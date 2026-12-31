//! Pure-Rust supply-chain verification for tachyk release artifacts.
//!
//! Implements cryptographic verification of:
//! - SHA-256 digests and `SHA256SUMS` checksum manifests,
//! - Sigstore Bundle v0.3 (`.sigstore.json`) keyless signatures:
//!   - Fulcio X.509 certificate chain validation against the Sigstore trusted root,
//!   - Subject Alternative Name (SAN) URI matching against a pinned workflow identity regexp,
//!   - Fulcio OIDC Issuer extension matching (`1.3.6.1.4.1.57264.1.8` / `1.3.6.1.4.1.57264.1.1`),
//!   - Rekor transparency log SET (`inclusionPromise.signedEntryTimestamp`) verification,
//!   - RFC 6962 Merkle inclusion proof verification when present,
//!   - Leaf certificate validity window check at Rekor `integratedTime`,
//!   - Rekor `hashedrekord` body binding to artifact digest, signature, and certificate,
//!   - Artifact signature verification under the leaf certificate public key via `aws-lc-rs`,
//! - SLSA v1 in-toto provenance (`.intoto.jsonl`) builder identity and subject digest checks.

use aws_lc_rs::signature::{self, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;
use x509_parser::der_parser::asn1_rs::FromDer;
use x509_parser::prelude::{
    GeneralName, SubjectPublicKeyInfo, X509Certificate, parse_x509_certificate,
};

/// Pinned GitHub Actions workflow certificate identity regexp for official tachyk releases.
pub const DEFAULT_RELEASE_IDENTITY_REGEXP: &str =
    r"^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v.+$";

/// Pinned OIDC issuer for GitHub Actions keyless Fulcio certificates.
pub const DEFAULT_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Embedded Sigstore Public Good TUF `trusted_root.json` (Fulcio CAs + Rekor transparency logs).
pub const SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT_JSON: &str = include_str!("sigstore_trusted_root.json");

const OID_FULCIO_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
const OID_FULCIO_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";

/// Errors returned by supply-chain verification.
#[derive(Debug, Error)]
pub enum SupplyChainError {
    #[error("I/O error for {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid JSON in {context}: {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid base64 in {context}: {source}")]
    Base64 {
        context: String,
        #[source]
        source: base64::DecodeError,
    },
    #[error("invalid identity regexp {pattern:?}: {source}")]
    InvalidIdentityRegexp {
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("artifact {path} is empty (0 bytes)")]
    EmptyArtifact { path: String },
    #[error("SHA-256 mismatch for {path}: expected {expected}, got {actual}")]
    DigestMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("checksum manifest {manifest} has no entry for {artifact}")]
    ChecksumNotFound { manifest: String, artifact: String },
    #[error("missing Sigstore bundle for {path}: refusing unverified artifact")]
    MissingBundle { path: String },
    #[error("invalid Sigstore bundle: {0}")]
    InvalidBundle(String),
    #[error("invalid X.509 certificate: {0}")]
    InvalidCertificate(String),
    #[error("Fulcio certificate chain verification failed: {0}")]
    CertificateChain(String),
    #[error(
        "certificate not valid at Rekor integratedTime {integrated_time} (valid {not_before}..={not_after})"
    )]
    CertificateNotValidAtSigningTime {
        integrated_time: i64,
        not_before: i64,
        not_after: i64,
    },
    #[error("certificate identity mismatch: none of {found:?} matched {expected_regexp:?}")]
    IdentityMismatch {
        found: Vec<String>,
        expected_regexp: String,
    },
    #[error("certificate OIDC issuer mismatch: expected {expected:?}, got {actual:?}")]
    IssuerMismatch { expected: String, actual: String },
    #[error("cryptographic signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("Rekor transparency log verification failed: {0}")]
    TransparencyLog(String),
    #[error("SLSA provenance verification failed: {0}")]
    ProvenanceInvalid(String),
}

/// Certificate identity regexp for one exact official release tag.
pub fn release_identity_regexp_for_tag(tag: &str) -> String {
    let tag = if tag.starts_with('v') {
        tag.to_string()
    } else {
        format!("v{tag}")
    };
    format!(
        r"^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/{}$",
        regex::escape(&tag)
    )
}

/// Verification policy pinning certificate identity, OIDC issuer, and Sigstore trust root.
#[derive(Debug, Clone)]
pub struct VerifyPolicy {
    pub identity_regexp: String,
    pub oidc_issuer: String,
    pub trust_root_json: Option<String>,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self {
            identity_regexp: DEFAULT_RELEASE_IDENTITY_REGEXP.to_string(),
            oidc_issuer: DEFAULT_OIDC_ISSUER.to_string(),
            trust_root_json: None,
        }
    }
}

/// Complete verification request for a release artifact.
#[derive(Debug, Clone)]
pub struct VerifyRequest {
    pub artifact: PathBuf,
    pub expected_sha256: Option<String>,
    pub checksums_path: Option<PathBuf>,
    pub checksums_bundle_path: Option<PathBuf>,
    pub bundle_path: Option<PathBuf>,
    pub provenance_path: Option<PathBuf>,
    pub provenance_bundle_path: Option<PathBuf>,
    pub policy: VerifyPolicy,
}

/// Summary of a verified Sigstore bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerificationSummary {
    pub bundle_path: String,
    pub identity: String,
    pub issuer: String,
    pub log_index: u64,
    pub integrated_time: i64,
    pub inclusion_proof_verified: bool,
}

/// Summary returned by verify_sigstore_dsse_bundle for a Sigstore v0.3 DSSE bundle.
#[derive(Debug, Clone)]
pub struct DsseVerificationSummary {
    pub payload_type: String,
    pub payload_bytes: Vec<u8>,
    pub identity: String,
    pub issuer: String,
    pub log_index: u64,
    pub integrated_time: i64,
    pub inclusion_proof_verified: bool,
}

/// Summary of a verified SLSA v1 provenance statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceVerificationSummary {
    pub provenance_path: String,
    pub builder_id: String,
    pub subject_name: String,
    pub subject_sha256: String,
    pub bundle_verified: bool,
}

/// Full report returned by `verify_artifact_supply_chain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainVerificationReport {
    pub artifact: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub checksum_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<BundleVerificationSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksums_bundle: Option<BundleVerificationSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ProvenanceVerificationSummary>,
}

// --- Sigstore Trusted Root schema ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustedRoot {
    #[serde(default)]
    certificate_authorities: Vec<TrustedCa>,
    #[serde(default)]
    tlogs: Vec<TrustedTlog>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustedCa {
    cert_chain: CertChain,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertChain {
    certificates: Vec<RawBytesHolder>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBytesHolder {
    raw_bytes: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustedTlog {
    log_id: LogIdHolder,
    public_key: TlogPublicKey,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogIdHolder {
    key_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlogPublicKey {
    raw_bytes: String,
    key_details: String,
}

// --- Sigstore Bundle v0.3 schema ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigstoreBundle {
    media_type: String,
    verification_material: VerificationMaterial,
    message_signature: Option<MessageSignature>,
    dsse_envelope: Option<DsseEnvelope>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsseEnvelope {
    payload_type: String,
    payload: String,
    #[serde(default)]
    signatures: Vec<DsseSignature>,
}

#[derive(Debug, Deserialize)]
struct DsseSignature {
    sig: String,
}

#[derive(Debug, Deserialize)]
struct DsseTlogBody {
    kind: String,
    spec: DsseTlogSpec,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsseTlogSpec {
    payload_hash: HashedRekordHash,
    #[serde(default)]
    signatures: Vec<DsseTlogSignature>,
}

#[derive(Debug, Deserialize)]
struct DsseTlogSignature {
    signature: String,
    verifier: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationMaterial {
    certificate: Option<RawBytesHolder>,
    x509_certificate_chain: Option<CertChain>,
    #[serde(default)]
    tlog_entries: Vec<TlogEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageSignature {
    message_digest: Option<MessageDigest>,
    signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageDigest {
    algorithm: String,
    digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlogEntry {
    log_index: String,
    log_id: LogIdHolder,
    integrated_time: String,
    inclusion_promise: Option<InclusionPromise>,
    inclusion_proof: Option<InclusionProof>,
    canonicalized_body: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InclusionPromise {
    signed_entry_timestamp: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InclusionProof {
    log_index: String,
    root_hash: String,
    tree_size: String,
    #[serde(default)]
    hashes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct HashedRekordBody {
    kind: String,
    spec: HashedRekordSpec,
}

#[derive(Debug, Deserialize)]
struct HashedRekordSpec {
    data: HashedRekordData,
    signature: HashedRekordSignature,
}

#[derive(Debug, Deserialize)]
struct HashedRekordData {
    hash: HashedRekordHash,
}

#[derive(Debug, Deserialize)]
struct HashedRekordHash {
    algorithm: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HashedRekordSignature {
    content: String,
    public_key: HashedRekordPubKey,
}

#[derive(Debug, Deserialize)]
struct HashedRekordPubKey {
    content: String,
}

// --- SLSA in-toto v1 schema ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InTotoStatement {
    #[serde(rename = "_type")]
    statement_type: String,
    predicate_type: String,
    #[serde(default)]
    subject: Vec<InTotoSubject>,
    predicate: SlsaPredicate,
}

#[derive(Debug, Deserialize)]
struct InTotoSubject {
    name: String,
    digest: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlsaPredicate {
    run_details: Option<SlsaRunDetails>,
}

#[derive(Debug, Deserialize)]
struct SlsaRunDetails {
    builder: Option<SlsaBuilder>,
}

#[derive(Debug, Deserialize)]
struct SlsaBuilder {
    id: String,
}

/// Computes the size in bytes, raw SHA-256 digest, and lowercase hex SHA-256 digest of a file.
pub fn compute_sha256(path: &Path) -> Result<(u64, [u8; 32], String), SupplyChainError> {
    let mut f = File::open(path).map_err(|e| SupplyChainError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| SupplyChainError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let hex = to_lower_hex(&digest);
    Ok((total, digest, hex))
}

fn to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn lookup_checksum_entry(
    manifest_path: &Path,
    artifact_name: &str,
) -> Result<String, SupplyChainError> {
    let content = fs::read_to_string(manifest_path).map_err(|e| SupplyChainError::Io {
        path: manifest_path.display().to_string(),
        source: e,
    })?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let cleaned = raw_name.trim_start_matches('*').trim_start_matches("./");
        if cleaned == artifact_name {
            return Ok(hash.to_ascii_lowercase());
        }
    }
    Err(SupplyChainError::ChecksumNotFound {
        manifest: manifest_path.display().to_string(),
        artifact: artifact_name.to_string(),
    })
}

fn load_trusted_root(policy: &VerifyPolicy) -> Result<TrustedRoot, SupplyChainError> {
    let json = policy
        .trust_root_json
        .as_deref()
        .unwrap_or(SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT_JSON);
    serde_json::from_str(json).map_err(|e| SupplyChainError::Json {
        context: "Sigstore trusted_root.json".to_string(),
        source: e,
    })
}

fn verification_alg_for_sig_oid(
    oid: &str,
) -> Option<&'static dyn signature::VerificationAlgorithm> {
    match oid {
        "1.2.840.10045.4.3.2" => Some(&signature::ECDSA_P256_SHA256_ASN1),
        "1.2.840.10045.4.3.3" => Some(&signature::ECDSA_P384_SHA384_ASN1),
        "1.3.101.112" => Some(&signature::ED25519),
        "1.2.840.113549.1.1.11" => Some(&signature::RSA_PKCS1_2048_8192_SHA256),
        "1.2.840.113549.1.1.12" => Some(&signature::RSA_PKCS1_2048_8192_SHA384),
        "1.2.840.113549.1.1.13" => Some(&signature::RSA_PKCS1_2048_8192_SHA512),
        _ => None,
    }
}

fn verification_alg_for_spki(
    spki: &SubjectPublicKeyInfo<'_>,
) -> Option<&'static dyn signature::VerificationAlgorithm> {
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    match alg_oid.as_str() {
        "1.2.840.10045.2.1" => {
            // EC public key: inspect curve OID in parameters.
            if let Some(params) = &spki.algorithm.parameters
                && let Ok(curve_oid) = params.as_oid()
            {
                return match curve_oid.to_id_string().as_str() {
                    "1.2.840.10045.3.1.7" => Some(&signature::ECDSA_P256_SHA256_ASN1),
                    "1.3.132.0.34" => Some(&signature::ECDSA_P384_SHA384_ASN1),
                    _ => None,
                };
            }
            None
        }
        "1.3.101.112" => Some(&signature::ED25519),
        "1.2.840.113549.1.1.1" => Some(&signature::RSA_PKCS1_2048_8192_SHA256),
        _ => None,
    }
}

fn verify_cert_signed_by(
    child: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<(), SupplyChainError> {
    if child.issuer() != issuer.subject() {
        return Err(SupplyChainError::CertificateChain(format!(
            "issuer DN mismatch: child issuer {:?} != parent subject {:?}",
            child.issuer(),
            issuer.subject()
        )));
    }
    let is_ca = issuer
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|bc| bc.value.ca);
    if !is_ca {
        return Err(SupplyChainError::CertificateChain(
            "issuer certificate does not have BasicConstraints CA=true".to_string(),
        ));
    }
    let sig_oid = child.signature_algorithm.algorithm.to_id_string();
    let alg = verification_alg_for_sig_oid(&sig_oid).ok_or_else(|| {
        SupplyChainError::CertificateChain(format!(
            "unsupported certificate signature OID {sig_oid}"
        ))
    })?;
    let pk = UnparsedPublicKey::new(alg, issuer.public_key().subject_public_key.as_ref());
    pk.verify(
        child.tbs_certificate.as_ref(),
        child.signature_value.as_ref(),
    )
    .map_err(|_| {
        SupplyChainError::CertificateChain("X.509 certificate signature check failed".to_string())
    })
}

fn verify_leaf_against_trusted_root(
    leaf: &X509Certificate<'_>,
    trusted_root: &TrustedRoot,
) -> Result<(), SupplyChainError> {
    let mut last_err = "no matching Fulcio CA found in trusted root".to_string();
    for ca in &trusted_root.certificate_authorities {
        if ca.cert_chain.certificates.is_empty() {
            continue;
        }
        let mut parsed_ders = Vec::with_capacity(ca.cert_chain.certificates.len());
        let mut ok_decode = true;
        for holder in &ca.cert_chain.certificates {
            match B64.decode(&holder.raw_bytes) {
                Ok(der) => parsed_ders.push(der),
                Err(_) => {
                    ok_decode = false;
                    break;
                }
            }
        }
        if !ok_decode {
            continue;
        }
        let mut certs = Vec::with_capacity(parsed_ders.len());
        for der in &parsed_ders {
            if let Ok((_, cert)) = parse_x509_certificate(der) {
                certs.push(cert);
            }
        }
        if certs.len() != parsed_ders.len() {
            continue;
        }
        // In Sigstore trusted_root.json, cert_chain.certificates is ordered [intermediate..., root].
        if verify_cert_signed_by(leaf, &certs[0]).is_err() {
            continue;
        }
        let mut chain_ok = true;
        for pair in certs.windows(2) {
            if let Err(e) = verify_cert_signed_by(&pair[0], &pair[1]) {
                last_err = e.to_string();
                chain_ok = false;
                break;
            }
        }
        if chain_ok {
            return Ok(());
        }
    }
    Err(SupplyChainError::CertificateChain(last_err))
}

fn extract_san_uris(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut uris = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::URI(uri) = name {
                uris.push((*uri).to_string());
            }
        }
    }
    uris
}

fn extract_fulcio_oidc_issuer(cert: &X509Certificate<'_>) -> Option<String> {
    // Prefer Issuer V2 (DER UTF8String) over Issuer V1 (raw UTF-8 bytes).
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == OID_FULCIO_ISSUER_V2
            && let Some(s) = parse_der_utf8_string(ext.value)
        {
            return Some(s);
        }
    }
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == OID_FULCIO_ISSUER_V1
            && let Ok(s) = std::str::from_utf8(ext.value)
        {
            return Some(s.to_string());
        }
    }
    None
}

fn parse_der_utf8_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 || bytes[0] != 0x0c {
        return None;
    }
    let (len, offset) = if bytes[1] & 0x80 == 0 {
        (bytes[1] as usize, 2)
    } else {
        let num_len_bytes = (bytes[1] & 0x7f) as usize;
        if num_len_bytes == 0 || num_len_bytes > 4 || bytes.len() < 2 + num_len_bytes {
            return None;
        }
        let mut l = 0usize;
        for &b in &bytes[2..2 + num_len_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_len_bytes)
    };
    if bytes.len() < offset + len {
        return None;
    }
    std::str::from_utf8(&bytes[offset..offset + len])
        .ok()
        .map(ToOwned::to_owned)
}

fn decode_pem_first_block(pem_str: &str) -> Result<Vec<u8>, SupplyChainError> {
    let mut b64 = String::new();
    let mut in_block = false;
    for line in pem_str.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") {
            in_block = true;
            continue;
        }
        if trimmed.starts_with("-----END ") {
            break;
        }
        if in_block {
            b64.push_str(trimmed);
        }
    }
    B64.decode(&b64).map_err(|e| SupplyChainError::Base64 {
        context: "PEM certificate in Rekor entry".to_string(),
        source: e,
    })
}

fn hash_merkle_leaf(leaf_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00u8]);
    hasher.update(leaf_bytes);
    hasher.finalize().into()
}

fn hash_merkle_children(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01u8]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn verify_merkle_inclusion_proof(
    leaf_bytes: &[u8],
    proof: &InclusionProof,
) -> Result<(), SupplyChainError> {
    let log_index: u64 = proof.log_index.parse().map_err(|_| {
        SupplyChainError::TransparencyLog(format!(
            "invalid inclusionProof.logIndex {:?}",
            proof.log_index
        ))
    })?;
    let tree_size: u64 = proof.tree_size.parse().map_err(|_| {
        SupplyChainError::TransparencyLog(format!(
            "invalid inclusionProof.treeSize {:?}",
            proof.tree_size
        ))
    })?;
    if tree_size == 0 || log_index >= tree_size {
        return Err(SupplyChainError::TransparencyLog(format!(
            "inclusionProof logIndex {log_index} out of range for treeSize {tree_size}"
        )));
    }
    let root_bytes = B64
        .decode(&proof.root_hash)
        .map_err(|e| SupplyChainError::Base64 {
            context: "inclusionProof.rootHash".to_string(),
            source: e,
        })?;
    if root_bytes.len() != 32 {
        return Err(SupplyChainError::TransparencyLog(
            "inclusionProof.rootHash is not 32 bytes".to_string(),
        ));
    }
    let mut expected_root = [0u8; 32];
    expected_root.copy_from_slice(&root_bytes);

    let mut hashes = Vec::with_capacity(proof.hashes.len());
    for h in &proof.hashes {
        let raw = B64.decode(h).map_err(|e| SupplyChainError::Base64 {
            context: "inclusionProof.hashes".to_string(),
            source: e,
        })?;
        if raw.len() != 32 {
            return Err(SupplyChainError::TransparencyLog(
                "inclusionProof hash is not 32 bytes".to_string(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        hashes.push(arr);
    }

    let mut fn_idx = log_index;
    let mut sn = tree_size - 1;
    let mut r = hash_merkle_leaf(leaf_bytes);
    for p in &hashes {
        if sn == 0 {
            return Err(SupplyChainError::TransparencyLog(
                "inclusionProof has trailing unexpected hashes".to_string(),
            ));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = hash_merkle_children(p, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = hash_merkle_children(&r, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn != 0 || r != expected_root {
        return Err(SupplyChainError::TransparencyLog(
            "Merkle inclusion proof root hash mismatch".to_string(),
        ));
    }
    Ok(())
}

fn verify_tlog_entry(
    entry: &TlogEntry,
    trusted_root: &TrustedRoot,
    artifact_sha256_hex: &str,
    sig_b64: &str,
    leaf_cert_der: &[u8],
) -> Result<(u64, i64, bool), SupplyChainError> {
    let tlog = trusted_root
        .tlogs
        .iter()
        .find(|t| t.log_id.key_id == entry.log_id.key_id)
        .ok_or_else(|| {
            SupplyChainError::TransparencyLog(format!(
                "untrusted Rekor logId {:?}",
                entry.log_id.key_id
            ))
        })?;

    let log_index: u64 = entry.log_index.parse().map_err(|_| {
        SupplyChainError::TransparencyLog(format!("invalid logIndex {:?}", entry.log_index))
    })?;
    let integrated_time: i64 = entry.integrated_time.parse().map_err(|_| {
        SupplyChainError::TransparencyLog(format!(
            "invalid integratedTime {:?}",
            entry.integrated_time
        ))
    })?;

    // Verify Rekor SET (inclusionPromise.signedEntryTimestamp).
    let promise = entry.inclusion_promise.as_ref().ok_or_else(|| {
        SupplyChainError::TransparencyLog(
            "Rekor entry is missing inclusionPromise.signedEntryTimestamp".to_string(),
        )
    })?;
    let log_id_bytes = B64
        .decode(&entry.log_id.key_id)
        .map_err(|e| SupplyChainError::Base64 {
            context: "tlogEntry.logId.keyId".to_string(),
            source: e,
        })?;
    let log_id_hex = to_lower_hex(&log_id_bytes);
    let canonical_payload = format!(
        r#"{{"body":{},"integratedTime":{},"logID":{},"logIndex":{}}}"#,
        serde_json::to_string(&entry.canonicalized_body).unwrap_or_default(),
        integrated_time,
        serde_json::to_string(&log_id_hex).unwrap_or_default(),
        log_index,
    );

    let set_sig =
        B64.decode(&promise.signed_entry_timestamp)
            .map_err(|e| SupplyChainError::Base64 {
                context: "inclusionPromise.signedEntryTimestamp".to_string(),
                source: e,
            })?;
    let tlog_spki_der =
        B64.decode(&tlog.public_key.raw_bytes)
            .map_err(|e| SupplyChainError::Base64 {
                context: "trusted_root tlog publicKey".to_string(),
                source: e,
            })?;
    let (_, spki) = SubjectPublicKeyInfo::from_der(&tlog_spki_der).map_err(|e| {
        SupplyChainError::TransparencyLog(format!("invalid Rekor public key SPKI: {e}"))
    })?;
    let alg: &'static dyn signature::VerificationAlgorithm =
        match tlog.public_key.key_details.as_str() {
            "PKIX_ECDSA_P256_SHA_256" => &signature::ECDSA_P256_SHA256_ASN1,
            "PKIX_ED25519" => &signature::ED25519,
            other => {
                return Err(SupplyChainError::TransparencyLog(format!(
                    "unsupported Rekor key details {other:?}"
                )));
            }
        };
    let tlog_pk = UnparsedPublicKey::new(alg, spki.subject_public_key.as_ref());
    tlog_pk
        .verify(canonical_payload.as_bytes(), &set_sig)
        .map_err(|_| {
            SupplyChainError::TransparencyLog("Rekor SET signature verification failed".to_string())
        })?;

    // Verify canonicalizedBody matches artifact digest, signature, and leaf certificate.
    let body_bytes =
        B64.decode(&entry.canonicalized_body)
            .map_err(|e| SupplyChainError::Base64 {
                context: "tlogEntry.canonicalizedBody".to_string(),
                source: e,
            })?;
    let rekord: HashedRekordBody =
        serde_json::from_slice(&body_bytes).map_err(|e| SupplyChainError::Json {
            context: "Rekor canonicalizedBody".to_string(),
            source: e,
        })?;
    if rekord.kind != "hashedrekord" {
        return Err(SupplyChainError::TransparencyLog(format!(
            "unsupported Rekor entry kind {:?} (expected hashedrekord)",
            rekord.kind
        )));
    }
    if !rekord
        .spec
        .data
        .hash
        .algorithm
        .eq_ignore_ascii_case("sha256")
    {
        return Err(SupplyChainError::TransparencyLog(format!(
            "unsupported Rekor hash algorithm {:?}",
            rekord.spec.data.hash.algorithm
        )));
    }
    if rekord.spec.data.hash.value.to_ascii_lowercase() != artifact_sha256_hex {
        return Err(SupplyChainError::TransparencyLog(format!(
            "Rekor entry hash {} does not match artifact SHA-256 {}",
            rekord.spec.data.hash.value, artifact_sha256_hex
        )));
    }
    if rekord.spec.signature.content != sig_b64 {
        return Err(SupplyChainError::TransparencyLog(
            "Rekor entry signature does not match bundle messageSignature".to_string(),
        ));
    }
    let rekord_cert_pem_bytes = B64
        .decode(&rekord.spec.signature.public_key.content)
        .map_err(|e| SupplyChainError::Base64 {
            context: "Rekor entry publicKey.content".to_string(),
            source: e,
        })?;
    let rekord_cert_pem = std::str::from_utf8(&rekord_cert_pem_bytes).map_err(|_| {
        SupplyChainError::TransparencyLog(
            "Rekor entry publicKey is not valid UTF-8 PEM".to_string(),
        )
    })?;
    let rekord_cert_der = decode_pem_first_block(rekord_cert_pem)?;
    if rekord_cert_der != leaf_cert_der {
        return Err(SupplyChainError::TransparencyLog(
            "Rekor entry certificate does not match bundle leaf certificate".to_string(),
        ));
    }

    let inclusion_proof_verified = if let Some(proof) = &entry.inclusion_proof {
        verify_merkle_inclusion_proof(&body_bytes, proof)?;
        true
    } else {
        false
    };

    Ok((log_index, integrated_time, inclusion_proof_verified))
}

/// Verifies a Sigstore Bundle (`.sigstore.json`) for an artifact against the pinned policy.
pub fn verify_sigstore_bundle(
    artifact_path: &Path,
    bundle_path: &Path,
    policy: &VerifyPolicy,
) -> Result<BundleVerificationSummary, SupplyChainError> {
    let identity_re = Regex::new(&policy.identity_regexp).map_err(|e| {
        SupplyChainError::InvalidIdentityRegexp {
            pattern: policy.identity_regexp.clone(),
            source: e,
        }
    })?;
    let trusted_root = load_trusted_root(policy)?;

    let artifact_bytes = fs::read(artifact_path).map_err(|e| SupplyChainError::Io {
        path: artifact_path.display().to_string(),
        source: e,
    })?;
    if artifact_bytes.is_empty() {
        return Err(SupplyChainError::EmptyArtifact {
            path: artifact_path.display().to_string(),
        });
    }
    let artifact_digest: [u8; 32] = Sha256::digest(&artifact_bytes).into();
    let artifact_sha256_hex = to_lower_hex(&artifact_digest);

    let bundle_text = fs::read_to_string(bundle_path).map_err(|e| SupplyChainError::Io {
        path: bundle_path.display().to_string(),
        source: e,
    })?;
    let bundle: SigstoreBundle =
        serde_json::from_str(&bundle_text).map_err(|e| SupplyChainError::Json {
            context: bundle_path.display().to_string(),
            source: e,
        })?;
    if !bundle
        .media_type
        .starts_with("application/vnd.dev.sigstore.bundle")
    {
        return Err(SupplyChainError::InvalidBundle(format!(
            "unexpected mediaType {:?}",
            bundle.media_type
        )));
    }

    let msg_sig = bundle.message_signature.as_ref().ok_or_else(|| {
        SupplyChainError::InvalidBundle("bundle is missing messageSignature".to_string())
    })?;
    if let Some(md) = &msg_sig.message_digest {
        if md.algorithm != "SHA2_256" {
            return Err(SupplyChainError::InvalidBundle(format!(
                "unsupported messageDigest algorithm {:?}",
                md.algorithm
            )));
        }
        let expected_digest = B64
            .decode(&md.digest)
            .map_err(|e| SupplyChainError::Base64 {
                context: "messageSignature.messageDigest.digest".to_string(),
                source: e,
            })?;
        if expected_digest.as_slice() != artifact_digest.as_slice() {
            return Err(SupplyChainError::DigestMismatch {
                path: artifact_path.display().to_string(),
                expected: to_lower_hex(&expected_digest),
                actual: artifact_sha256_hex,
            });
        }
    }

    let leaf_b64 = bundle
        .verification_material
        .certificate
        .as_ref()
        .map(|c| c.raw_bytes.as_str())
        .or_else(|| {
            bundle
                .verification_material
                .x509_certificate_chain
                .as_ref()
                .and_then(|c| c.certificates.first())
                .map(|c| c.raw_bytes.as_str())
        })
        .ok_or_else(|| {
            SupplyChainError::InvalidBundle("bundle is missing leaf certificate".to_string())
        })?;
    let leaf_cert_der = B64.decode(leaf_b64).map_err(|e| SupplyChainError::Base64 {
        context: "verificationMaterial.certificate".to_string(),
        source: e,
    })?;
    let (_, leaf_cert) = parse_x509_certificate(&leaf_cert_der)
        .map_err(|e| SupplyChainError::InvalidCertificate(e.to_string()))?;

    // 1. Verify Fulcio certificate chain against trusted root.
    verify_leaf_against_trusted_root(&leaf_cert, &trusted_root)?;

    // 2. Verify SAN URI identity matches pinned regexp.
    let uris = extract_san_uris(&leaf_cert);
    let matched_identity = uris
        .iter()
        .find(|u| identity_re.is_match(u))
        .cloned()
        .ok_or_else(|| SupplyChainError::IdentityMismatch {
            found: uris,
            expected_regexp: policy.identity_regexp.clone(),
        })?;

    // 3. Verify Fulcio OIDC issuer extension matches pinned issuer.
    let actual_issuer =
        extract_fulcio_oidc_issuer(&leaf_cert).ok_or_else(|| SupplyChainError::IssuerMismatch {
            expected: policy.oidc_issuer.clone(),
            actual: "<missing Fulcio OIDC issuer extension>".to_string(),
        })?;
    if actual_issuer != policy.oidc_issuer {
        return Err(SupplyChainError::IssuerMismatch {
            expected: policy.oidc_issuer.clone(),
            actual: actual_issuer,
        });
    }

    // 4. Verify Rekor transparency log entry (SET, Merkle inclusion proof, hashedrekord binding).
    let entry = bundle
        .verification_material
        .tlog_entries
        .first()
        .ok_or_else(|| {
            SupplyChainError::TransparencyLog(
                "bundle contains no Rekor transparency log entries".to_string(),
            )
        })?;
    let (log_index, integrated_time, inclusion_proof_verified) = verify_tlog_entry(
        entry,
        &trusted_root,
        &artifact_sha256_hex,
        &msg_sig.signature,
        &leaf_cert_der,
    )?;

    // 5. Verify certificate validity window at Rekor integratedTime.
    let not_before = leaf_cert.validity().not_before.timestamp();
    let not_after = leaf_cert.validity().not_after.timestamp();
    if integrated_time < not_before || integrated_time > not_after {
        return Err(SupplyChainError::CertificateNotValidAtSigningTime {
            integrated_time,
            not_before,
            not_after,
        });
    }

    // 6. Verify artifact signature using leaf certificate public key.
    let sig_bytes = B64
        .decode(&msg_sig.signature)
        .map_err(|e| SupplyChainError::Base64 {
            context: "messageSignature.signature".to_string(),
            source: e,
        })?;
    let alg = verification_alg_for_spki(leaf_cert.public_key()).ok_or_else(|| {
        SupplyChainError::SignatureInvalid(
            "unsupported leaf certificate public key algorithm".to_string(),
        )
    })?;
    let leaf_pk = UnparsedPublicKey::new(alg, leaf_cert.public_key().subject_public_key.as_ref());
    leaf_pk.verify(&artifact_bytes, &sig_bytes).map_err(|_| {
        SupplyChainError::SignatureInvalid(
            "artifact signature does not verify under leaf certificate".to_string(),
        )
    })?;

    Ok(BundleVerificationSummary {
        bundle_path: bundle_path.display().to_string(),
        identity: matched_identity,
        issuer: actual_issuer,
        log_index,
        integrated_time,
        inclusion_proof_verified,
    })
}

fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn verify_dsse_tlog_entry(
    entry: &TlogEntry,
    trusted_root: &TrustedRoot,
    payload_sha256_hex: &str,
    sig_b64: &str,
    leaf_cert_der: &[u8],
) -> Result<(u64, i64, bool), SupplyChainError> {
    let tlog = trusted_root
        .tlogs
        .iter()
        .find(|t| t.log_id.key_id == entry.log_id.key_id)
        .ok_or_else(|| {
            SupplyChainError::TransparencyLog(format!(
                "untrusted Rekor logId {:?}",
                entry.log_id.key_id
            ))
        })?;
    let log_index: u64 = entry.log_index.parse().map_err(|_| {
        SupplyChainError::TransparencyLog(format!("invalid logIndex {:?}", entry.log_index))
    })?;
    let integrated_time: i64 = entry.integrated_time.parse().map_err(|_| {
        SupplyChainError::TransparencyLog(format!(
            "invalid integratedTime {:?}",
            entry.integrated_time
        ))
    })?;
    let promise = entry.inclusion_promise.as_ref().ok_or_else(|| {
        SupplyChainError::TransparencyLog(
            "Rekor entry is missing inclusionPromise.signedEntryTimestamp".to_string(),
        )
    })?;
    let log_id_bytes = B64
        .decode(&entry.log_id.key_id)
        .map_err(|e| SupplyChainError::Base64 {
            context: "tlogEntry.logId.keyId".to_string(),
            source: e,
        })?;
    let log_id_hex = to_lower_hex(&log_id_bytes);
    let canonical_payload = format!(
        r#"{{"body":{},"integratedTime":{},"logID":{},"logIndex":{}}}"#,
        serde_json::to_string(&entry.canonicalized_body).unwrap_or_default(),
        integrated_time,
        serde_json::to_string(&log_id_hex).unwrap_or_default(),
        log_index,
    );
    let set_sig =
        B64.decode(&promise.signed_entry_timestamp)
            .map_err(|e| SupplyChainError::Base64 {
                context: "inclusionPromise.signedEntryTimestamp".to_string(),
                source: e,
            })?;
    let tlog_spki_der =
        B64.decode(&tlog.public_key.raw_bytes)
            .map_err(|e| SupplyChainError::Base64 {
                context: "trusted_root tlog publicKey".to_string(),
                source: e,
            })?;
    let (_, spki) = SubjectPublicKeyInfo::from_der(&tlog_spki_der).map_err(|e| {
        SupplyChainError::TransparencyLog(format!("invalid Rekor public key SPKI: {e}"))
    })?;
    let alg: &'static dyn signature::VerificationAlgorithm =
        match tlog.public_key.key_details.as_str() {
            "PKIX_ECDSA_P256_SHA_256" => &signature::ECDSA_P256_SHA256_ASN1,
            "PKIX_ED25519" => &signature::ED25519,
            other => {
                return Err(SupplyChainError::TransparencyLog(format!(
                    "unsupported Rekor key details {other:?}"
                )));
            }
        };
    let tlog_pk = UnparsedPublicKey::new(alg, spki.subject_public_key.as_ref());
    tlog_pk
        .verify(canonical_payload.as_bytes(), &set_sig)
        .map_err(|_| {
            SupplyChainError::TransparencyLog("Rekor SET signature verification failed".to_string())
        })?;
    let body_bytes =
        B64.decode(&entry.canonicalized_body)
            .map_err(|e| SupplyChainError::Base64 {
                context: "tlogEntry.canonicalizedBody".to_string(),
                source: e,
            })?;
    let dsse_entry: DsseTlogBody =
        serde_json::from_slice(&body_bytes).map_err(|e| SupplyChainError::Json {
            context: "Rekor DSSE canonicalizedBody".to_string(),
            source: e,
        })?;
    if dsse_entry.kind != "dsse" {
        return Err(SupplyChainError::TransparencyLog(format!(
            "unsupported Rekor entry kind {:?} (expected dsse)",
            dsse_entry.kind
        )));
    }
    if !dsse_entry
        .spec
        .payload_hash
        .algorithm
        .eq_ignore_ascii_case("sha256")
    {
        return Err(SupplyChainError::TransparencyLog(format!(
            "unsupported Rekor DSSE hash algorithm {:?}",
            dsse_entry.spec.payload_hash.algorithm
        )));
    }
    if dsse_entry.spec.payload_hash.value.to_ascii_lowercase() != payload_sha256_hex {
        return Err(SupplyChainError::TransparencyLog(format!(
            "Rekor DSSE payload hash {} does not match bundle payload SHA-256 {}",
            dsse_entry.spec.payload_hash.value, payload_sha256_hex
        )));
    }
    let mut matched_sig = false;
    for s in &dsse_entry.spec.signatures {
        if s.signature != sig_b64 {
            continue;
        }
        let cert_pem_bytes = B64
            .decode(&s.verifier)
            .map_err(|e| SupplyChainError::Base64 {
                context: "Rekor DSSE signature verifier".to_string(),
                source: e,
            })?;
        let cert_pem = std::str::from_utf8(&cert_pem_bytes).map_err(|_| {
            SupplyChainError::TransparencyLog(
                "Rekor DSSE verifier is not valid UTF-8 PEM".to_string(),
            )
        })?;
        let cert_der = decode_pem_first_block(cert_pem)?;
        if cert_der == leaf_cert_der {
            matched_sig = true;
            break;
        }
    }
    if !matched_sig {
        return Err(SupplyChainError::TransparencyLog(
            "Rekor DSSE entry does not match bundle signature and leaf certificate".to_string(),
        ));
    }
    let inclusion_proof_verified = if let Some(proof) = &entry.inclusion_proof {
        verify_merkle_inclusion_proof(&body_bytes, proof)?;
        true
    } else {
        false
    };
    Ok((log_index, integrated_time, inclusion_proof_verified))
}

/// Verifies a Sigstore v0.3 bundle carrying a DSSE envelope against the pinned policy.
pub fn verify_sigstore_dsse_bundle(
    bundle_json: &str,
    policy: &VerifyPolicy,
) -> Result<DsseVerificationSummary, SupplyChainError> {
    let identity_re = Regex::new(&policy.identity_regexp).map_err(|e| {
        SupplyChainError::InvalidIdentityRegexp {
            pattern: policy.identity_regexp.clone(),
            source: e,
        }
    })?;
    let trusted_root = load_trusted_root(policy)?;
    let bundle: SigstoreBundle =
        serde_json::from_str(bundle_json).map_err(|e| SupplyChainError::Json {
            context: "Sigstore DSSE bundle".to_string(),
            source: e,
        })?;
    if !bundle
        .media_type
        .starts_with("application/vnd.dev.sigstore.bundle")
    {
        return Err(SupplyChainError::InvalidBundle(format!(
            "unexpected mediaType {:?}",
            bundle.media_type
        )));
    }
    let envelope = bundle.dsse_envelope.as_ref().ok_or_else(|| {
        SupplyChainError::InvalidBundle("bundle is missing dsseEnvelope".to_string())
    })?;
    let payload_bytes = B64
        .decode(&envelope.payload)
        .map_err(|e| SupplyChainError::Base64 {
            context: "dsseEnvelope.payload".to_string(),
            source: e,
        })?;
    if payload_bytes.is_empty() {
        return Err(SupplyChainError::InvalidBundle(
            "dsseEnvelope.payload is empty".to_string(),
        ));
    }
    let first_sig = envelope.signatures.first().ok_or_else(|| {
        SupplyChainError::InvalidBundle("dsseEnvelope contains no signatures".to_string())
    })?;
    let payload_digest: [u8; 32] = Sha256::digest(&payload_bytes).into();
    let payload_sha256_hex = to_lower_hex(&payload_digest);
    let leaf_b64 = bundle
        .verification_material
        .certificate
        .as_ref()
        .map(|c| c.raw_bytes.as_str())
        .or_else(|| {
            bundle
                .verification_material
                .x509_certificate_chain
                .as_ref()
                .and_then(|c| c.certificates.first())
                .map(|c| c.raw_bytes.as_str())
        })
        .ok_or_else(|| {
            SupplyChainError::InvalidBundle("bundle is missing leaf certificate".to_string())
        })?;
    let leaf_cert_der = B64.decode(leaf_b64).map_err(|e| SupplyChainError::Base64 {
        context: "verificationMaterial.certificate".to_string(),
        source: e,
    })?;
    let (_, leaf_cert) = parse_x509_certificate(&leaf_cert_der)
        .map_err(|e| SupplyChainError::InvalidCertificate(e.to_string()))?;
    verify_leaf_against_trusted_root(&leaf_cert, &trusted_root)?;
    let uris = extract_san_uris(&leaf_cert);
    let matched_identity = uris
        .iter()
        .find(|u| identity_re.is_match(u))
        .cloned()
        .ok_or_else(|| SupplyChainError::IdentityMismatch {
            found: uris,
            expected_regexp: policy.identity_regexp.clone(),
        })?;
    let actual_issuer =
        extract_fulcio_oidc_issuer(&leaf_cert).ok_or_else(|| SupplyChainError::IssuerMismatch {
            expected: policy.oidc_issuer.clone(),
            actual: "<missing Fulcio OIDC issuer extension>".to_string(),
        })?;
    if actual_issuer != policy.oidc_issuer {
        return Err(SupplyChainError::IssuerMismatch {
            expected: policy.oidc_issuer.clone(),
            actual: actual_issuer,
        });
    }
    let entry = bundle
        .verification_material
        .tlog_entries
        .first()
        .ok_or_else(|| {
            SupplyChainError::TransparencyLog(
                "bundle contains no Rekor transparency log entries".to_string(),
            )
        })?;
    let (log_index, integrated_time, inclusion_proof_verified) = verify_dsse_tlog_entry(
        entry,
        &trusted_root,
        &payload_sha256_hex,
        &first_sig.sig,
        &leaf_cert_der,
    )?;
    let not_before = leaf_cert.validity().not_before.timestamp();
    let not_after = leaf_cert.validity().not_after.timestamp();
    if integrated_time < not_before || integrated_time > not_after {
        return Err(SupplyChainError::CertificateNotValidAtSigningTime {
            integrated_time,
            not_before,
            not_after,
        });
    }
    let sig_bytes = B64
        .decode(&first_sig.sig)
        .map_err(|e| SupplyChainError::Base64 {
            context: "dsseEnvelope.signatures[0].sig".to_string(),
            source: e,
        })?;
    let alg = verification_alg_for_spki(leaf_cert.public_key()).ok_or_else(|| {
        SupplyChainError::SignatureInvalid(
            "unsupported leaf certificate public key algorithm".to_string(),
        )
    })?;
    let leaf_pk = UnparsedPublicKey::new(alg, leaf_cert.public_key().subject_public_key.as_ref());
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);
    leaf_pk.verify(&pae, &sig_bytes).map_err(|_| {
        SupplyChainError::SignatureInvalid(
            "DSSE signature does not verify under leaf certificate".to_string(),
        )
    })?;
    Ok(DsseVerificationSummary {
        payload_type: envelope.payload_type.clone(),
        payload_bytes,
        identity: matched_identity,
        issuer: actual_issuer,
        log_index,
        integrated_time,
        inclusion_proof_verified,
    })
}

/// Verifies an in-toto v1 SLSA v1 provenance file (`.intoto.jsonl`) against the artifact SHA-256
/// digest and pinned release builder identity.
pub fn verify_slsa_provenance(
    artifact_sha256_hex: &str,
    provenance_path: &Path,
    provenance_bundle_path: Option<&Path>,
    policy: &VerifyPolicy,
) -> Result<ProvenanceVerificationSummary, SupplyChainError> {
    let identity_re = Regex::new(&policy.identity_regexp).map_err(|e| {
        SupplyChainError::InvalidIdentityRegexp {
            pattern: policy.identity_regexp.clone(),
            source: e,
        }
    })?;

    let bundle_verified = if let Some(bp) = provenance_bundle_path {
        verify_sigstore_bundle(provenance_path, bp, policy)?;
        true
    } else {
        let auto = PathBuf::from(format!("{}.sigstore.json", provenance_path.display()));
        if auto.is_file() {
            verify_sigstore_bundle(provenance_path, &auto, policy)?;
            true
        } else {
            return Err(SupplyChainError::MissingBundle {
                path: provenance_path.display().to_string(),
            });
        }
    };

    let content = fs::read_to_string(provenance_path).map_err(|e| SupplyChainError::Io {
        path: provenance_path.display().to_string(),
        source: e,
    })?;
    let target = artifact_sha256_hex.to_ascii_lowercase();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let stmt: InTotoStatement =
            serde_json::from_str(trimmed).map_err(|e| SupplyChainError::Json {
                context: provenance_path.display().to_string(),
                source: e,
            })?;
        if stmt.statement_type != "https://in-toto.io/Statement/v1" {
            return Err(SupplyChainError::ProvenanceInvalid(format!(
                "unexpected in-toto statement type {:?}",
                stmt.statement_type
            )));
        }
        if stmt.predicate_type != "https://slsa.dev/provenance/v1" {
            return Err(SupplyChainError::ProvenanceInvalid(format!(
                "unexpected SLSA predicateType {:?}",
                stmt.predicate_type
            )));
        }
        let builder_id = stmt
            .predicate
            .run_details
            .as_ref()
            .and_then(|r| r.builder.as_ref())
            .map(|b| b.id.as_str())
            .ok_or_else(|| {
                SupplyChainError::ProvenanceInvalid(
                    "SLSA provenance is missing predicate.runDetails.builder.id".to_string(),
                )
            })?;
        if !identity_re.is_match(builder_id) {
            return Err(SupplyChainError::ProvenanceInvalid(format!(
                "SLSA builder.id {:?} does not match pinned identity {:?}",
                builder_id, policy.identity_regexp
            )));
        }
        for subj in &stmt.subject {
            if let Some(sha) = subj.digest.get("sha256")
                && sha.to_ascii_lowercase() == target
            {
                return Ok(ProvenanceVerificationSummary {
                    provenance_path: provenance_path.display().to_string(),
                    builder_id: builder_id.to_string(),
                    subject_name: subj.name.clone(),
                    subject_sha256: target,
                    bundle_verified,
                });
            }
        }
    }

    Err(SupplyChainError::ProvenanceInvalid(format!(
        "no SLSA provenance subject in {} matched artifact SHA-256 {target}",
        provenance_path.display()
    )))
}

/// Runs full fail-closed supply-chain verification for an artifact.
///
/// Requires at least one cryptographic Sigstore bundle check (either directly on the artifact or
/// via a signed `SHA256SUMS` manifest) and fails closed if none is supplied or any check fails.
pub fn verify_artifact_supply_chain(
    req: &VerifyRequest,
) -> Result<SupplyChainVerificationReport, SupplyChainError> {
    let (size_bytes, _, sha256) = compute_sha256(&req.artifact)?;
    if size_bytes == 0 {
        return Err(SupplyChainError::EmptyArtifact {
            path: req.artifact.display().to_string(),
        });
    }

    let mut checksum_verified = false;
    if let Some(expected) = &req.expected_sha256 {
        let norm = expected.trim().to_ascii_lowercase();
        if sha256 != norm {
            return Err(SupplyChainError::DigestMismatch {
                path: req.artifact.display().to_string(),
                expected: norm,
                actual: sha256,
            });
        }
        checksum_verified = true;
    }

    let mut checksums_bundle_summary = None;
    if let Some(checksums_path) = &req.checksums_path {
        let artifact_name = req
            .artifact
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| SupplyChainError::ChecksumNotFound {
                manifest: checksums_path.display().to_string(),
                artifact: req.artifact.display().to_string(),
            })?;
        let expected = lookup_checksum_entry(checksums_path, artifact_name)?;
        if sha256 != expected {
            return Err(SupplyChainError::DigestMismatch {
                path: req.artifact.display().to_string(),
                expected,
                actual: sha256,
            });
        }
        checksum_verified = true;

        let resolved_sums_bundle = req.checksums_bundle_path.clone().or_else(|| {
            let candidate = PathBuf::from(format!("{}.sigstore.json", checksums_path.display()));
            candidate.is_file().then_some(candidate)
        });
        if let Some(bp) = resolved_sums_bundle {
            checksums_bundle_summary =
                Some(verify_sigstore_bundle(checksums_path, &bp, &req.policy)?);
        }
    }

    let resolved_bundle = req.bundle_path.clone().or_else(|| {
        let candidate = PathBuf::from(format!("{}.sigstore.json", req.artifact.display()));
        candidate.is_file().then_some(candidate)
    });
    let bundle_summary = if let Some(bp) = resolved_bundle {
        Some(verify_sigstore_bundle(&req.artifact, &bp, &req.policy)?)
    } else {
        None
    };

    if bundle_summary.is_none() && checksums_bundle_summary.is_none() {
        return Err(SupplyChainError::MissingBundle {
            path: req.artifact.display().to_string(),
        });
    }

    let provenance_summary = if let Some(prov_path) = &req.provenance_path {
        Some(verify_slsa_provenance(
            &sha256,
            prov_path,
            req.provenance_bundle_path.as_deref(),
            &req.policy,
        )?)
    } else {
        None
    };

    Ok(SupplyChainVerificationReport {
        artifact: req.artifact.display().to_string(),
        size_bytes,
        sha256,
        checksum_verified,
        bundle: bundle_summary,
        checksums_bundle: checksums_bundle_summary,
        provenance: provenance_summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa,
        Issuer, KeyPair as RcgenKeyPair, SanType,
    };
    use tempfile::TempDir;

    struct SyntheticFixture {
        _dir: TempDir,
        artifact_path: PathBuf,
        bundle_path: PathBuf,
        provenance_path: PathBuf,
        provenance_bundle_path: PathBuf,
        checksums_path: PathBuf,
        checksums_bundle_path: PathBuf,
        trust_root_json: String,
    }

    fn der_utf8_string(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        let mut out = vec![0x0cu8];
        if bytes.len() < 128 {
            out.push(bytes.len() as u8);
        } else {
            out.push(0x81);
            out.push(bytes.len() as u8);
        }
        out.extend_from_slice(bytes);
        out
    }

    fn build_signed_bundle(
        artifact_bytes: &[u8],
        leaf_pem: &str,
        leaf_der: &[u8],
        leaf_pkcs8: &[u8],
        rekor_kp: &EcdsaKeyPair,
        rekor_log_id_b64: &str,
        integrated_time: i64,
    ) -> String {
        let rng = SystemRandom::new();
        let leaf_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8)
            .expect("leaf pkcs8");
        let digest: [u8; 32] = Sha256::digest(artifact_bytes).into();
        let digest_hex = to_lower_hex(&digest);
        let sig = leaf_kp.sign(&rng, artifact_bytes).expect("sign artifact");
        let sig_b64 = B64.encode(sig.as_ref());

        let rekord_body = serde_json::json!({
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": { "hash": { "algorithm": "sha256", "value": digest_hex } },
                "signature": {
                    "content": sig_b64,
                    "publicKey": { "content": B64.encode(leaf_pem.as_bytes()) }
                }
            }
        });
        let rekord_body_bytes = serde_json::to_vec(&rekord_body).unwrap();
        let canonicalized_body_b64 = B64.encode(&rekord_body_bytes);

        let log_id_bytes = B64.decode(rekor_log_id_b64).unwrap();
        let log_id_hex = to_lower_hex(&log_id_bytes);
        let log_index = 42u64;
        let set_payload = format!(
            r#"{{"body":{},"integratedTime":{},"logID":{},"logIndex":{}}}"#,
            serde_json::to_string(&canonicalized_body_b64).unwrap(),
            integrated_time,
            serde_json::to_string(&log_id_hex).unwrap(),
            log_index
        );
        let set_sig = rekor_kp
            .sign(&rng, set_payload.as_bytes())
            .expect("sign set");
        let leaf_hash = hash_merkle_leaf(&rekord_body_bytes);

        serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": { "rawBytes": B64.encode(leaf_der) },
                "tlogEntries": [{
                    "logIndex": log_index.to_string(),
                    "logId": { "keyId": rekor_log_id_b64 },
                    "integratedTime": integrated_time.to_string(),
                    "inclusionPromise": {
                        "signedEntryTimestamp": B64.encode(set_sig.as_ref())
                    },
                    "inclusionProof": {
                        "logIndex": "0",
                        "rootHash": B64.encode(leaf_hash),
                        "treeSize": "1",
                        "hashes": []
                    },
                    "canonicalizedBody": canonicalized_body_b64
                }]
            },
            "messageSignature": {
                "messageDigest": {
                    "algorithm": "SHA2_256",
                    "digest": B64.encode(digest)
                },
                "signature": sig_b64
            }
        })
        .to_string()
    }

    fn create_synthetic_fixture(san_uri: &str, oidc_issuer: &str) -> SyntheticFixture {
        let dir = TempDir::new().unwrap();

        // Root CA
        let ca_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test-fulcio-root");
        ca_params.distinguished_name = dn;
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_kp);

        // Leaf cert signed by CA with Fulcio SAN URI + OIDC Issuer extension.
        let leaf_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::default();
        leaf_params.subject_alt_names = vec![SanType::URI(san_uri.try_into().unwrap())];
        let mut ext = CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
            der_utf8_string(oidc_issuer),
        );
        ext.set_criticality(false);
        leaf_params.custom_extensions.push(ext);
        let leaf_cert = leaf_params.signed_by(&leaf_kp, &ca_issuer).unwrap();
        let leaf_der = leaf_cert.der().to_vec();
        let leaf_pem = leaf_cert.pem();
        let leaf_pkcs8 = leaf_kp.serialize_der();

        // Rekor ECDSA P-256 keypair (build SPKI DER from raw uncompressed point).
        let rng = SystemRandom::new();
        let rekor_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("gen rekor");
        let rekor_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rekor_pkcs8.as_ref())
                .unwrap();
        // Fixed ASN.1 DER prefix for P-256 SubjectPublicKeyInfo (26 bytes) + 65-byte uncompressed point.
        let mut rekor_spki = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        rekor_spki.extend_from_slice(rekor_kp.public_key().as_ref());
        let log_id: [u8; 32] = Sha256::digest(&rekor_spki).into();
        let log_id_b64 = B64.encode(log_id);

        let trust_root_json = serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "certificateAuthorities": [{
                "certChain": {
                    "certificates": [{ "rawBytes": B64.encode(ca_cert.der()) }]
                }
            }],
            "tlogs": [{
                "logId": { "keyId": log_id_b64 },
                "publicKey": {
                    "rawBytes": B64.encode(&rekor_spki),
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256"
                }
            }]
        })
        .to_string();

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let artifact_bytes = b"tachyk-v0.5.0-test-binary-payload";
        let artifact_path = dir.path().join("tachyk-v0.5.0-linux-x86_64.tar.gz");
        fs::write(&artifact_path, artifact_bytes).unwrap();
        let (_, _, artifact_sha) = compute_sha256(&artifact_path).unwrap();

        let bundle_path = dir
            .path()
            .join("tachyk-v0.5.0-linux-x86_64.tar.gz.sigstore.json");
        fs::write(
            &bundle_path,
            build_signed_bundle(
                artifact_bytes,
                &leaf_pem,
                &leaf_der,
                &leaf_pkcs8,
                &rekor_kp,
                &log_id_b64,
                now_secs,
            ),
        )
        .unwrap();

        let checksums_path = dir.path().join("SHA256SUMS");
        let checksums_bytes = format!("{artifact_sha}  ./tachyk-v0.5.0-linux-x86_64.tar.gz\n");
        fs::write(&checksums_path, &checksums_bytes).unwrap();
        let checksums_bundle_path = dir.path().join("SHA256SUMS.sigstore.json");
        fs::write(
            &checksums_bundle_path,
            build_signed_bundle(
                checksums_bytes.as_bytes(),
                &leaf_pem,
                &leaf_der,
                &leaf_pkcs8,
                &rekor_kp,
                &log_id_b64,
                now_secs,
            ),
        )
        .unwrap();

        let provenance_path = dir.path().join("tachyk-0.5.0.intoto.jsonl");
        let prov_json = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{
                "name": "tachyk-v0.5.0-linux-x86_64.tar.gz",
                "digest": { "sha256": artifact_sha }
            }],
            "predicate": {
                "runDetails": {
                    "builder": { "id": san_uri }
                }
            }
        })
        .to_string();
        fs::write(&provenance_path, format!("{prov_json}\n")).unwrap();
        let provenance_bundle_path = dir.path().join("tachyk-0.5.0.intoto.jsonl.sigstore.json");
        fs::write(
            &provenance_bundle_path,
            build_signed_bundle(
                format!("{prov_json}\n").as_bytes(),
                &leaf_pem,
                &leaf_der,
                &leaf_pkcs8,
                &rekor_kp,
                &log_id_b64,
                now_secs,
            ),
        )
        .unwrap();

        SyntheticFixture {
            _dir: dir,
            artifact_path,
            bundle_path,
            provenance_path,
            provenance_bundle_path,
            checksums_path,
            checksums_bundle_path,
            trust_root_json,
        }
    }

    #[test]
    fn verifies_valid_bundle_checksums_and_slsa_provenance() {
        let fx = create_synthetic_fixture(
            "https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
            DEFAULT_OIDC_ISSUER,
        );
        let req = VerifyRequest {
            artifact: fx.artifact_path.clone(),
            expected_sha256: None,
            checksums_path: Some(fx.checksums_path.clone()),
            checksums_bundle_path: Some(fx.checksums_bundle_path.clone()),
            bundle_path: Some(fx.bundle_path.clone()),
            provenance_path: Some(fx.provenance_path.clone()),
            provenance_bundle_path: Some(fx.provenance_bundle_path.clone()),
            policy: VerifyPolicy {
                trust_root_json: Some(fx.trust_root_json),
                ..VerifyPolicy::default()
            },
        };
        let report = verify_artifact_supply_chain(&req).expect("valid supply chain");
        assert!(report.checksum_verified);
        assert!(report.bundle.as_ref().unwrap().inclusion_proof_verified);
        assert!(report.checksums_bundle.is_some());
        assert!(report.provenance.as_ref().unwrap().bundle_verified);
    }

    #[test]
    fn rejects_tampered_binary() {
        let fx = create_synthetic_fixture(
            "https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
            DEFAULT_OIDC_ISSUER,
        );
        fs::write(&fx.artifact_path, b"tampered-payload").unwrap();
        let req = VerifyRequest {
            artifact: fx.artifact_path.clone(),
            expected_sha256: None,
            checksums_path: None,
            checksums_bundle_path: None,
            bundle_path: Some(fx.bundle_path.clone()),
            provenance_path: None,
            provenance_bundle_path: None,
            policy: VerifyPolicy {
                trust_root_json: Some(fx.trust_root_json),
                ..VerifyPolicy::default()
            },
        };
        let err = verify_artifact_supply_chain(&req).unwrap_err();
        assert!(matches!(
            err,
            SupplyChainError::DigestMismatch { .. } | SupplyChainError::SignatureInvalid(_)
        ));
    }

    #[test]
    fn rejects_wrong_certificate_identity() {
        let fx = create_synthetic_fixture(
            "https://github.com/attacker/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
            DEFAULT_OIDC_ISSUER,
        );
        let req = VerifyRequest {
            artifact: fx.artifact_path.clone(),
            expected_sha256: None,
            checksums_path: None,
            checksums_bundle_path: None,
            bundle_path: Some(fx.bundle_path.clone()),
            provenance_path: None,
            provenance_bundle_path: None,
            policy: VerifyPolicy {
                trust_root_json: Some(fx.trust_root_json),
                ..VerifyPolicy::default()
            },
        };
        let err = verify_artifact_supply_chain(&req).unwrap_err();
        assert!(matches!(err, SupplyChainError::IdentityMismatch { .. }));
    }

    #[test]
    fn rejects_wrong_oidc_issuer() {
        let fx = create_synthetic_fixture(
            "https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
            "https://evil.example.com",
        );
        let req = VerifyRequest {
            artifact: fx.artifact_path.clone(),
            expected_sha256: None,
            checksums_path: None,
            checksums_bundle_path: None,
            bundle_path: Some(fx.bundle_path.clone()),
            provenance_path: None,
            provenance_bundle_path: None,
            policy: VerifyPolicy {
                trust_root_json: Some(fx.trust_root_json),
                ..VerifyPolicy::default()
            },
        };
        let err = verify_artifact_supply_chain(&req).unwrap_err();
        assert!(matches!(err, SupplyChainError::IssuerMismatch { .. }));
    }

    #[test]
    fn rejects_missing_signature_bundle() {
        let dir = TempDir::new().unwrap();
        let artifact = dir.path().join("tachyk");
        fs::write(&artifact, b"unsigned-binary").unwrap();
        let req = VerifyRequest {
            artifact,
            expected_sha256: None,
            checksums_path: None,
            checksums_bundle_path: None,
            bundle_path: None,
            provenance_path: None,
            provenance_bundle_path: None,
            policy: VerifyPolicy::default(),
        };
        let err = verify_artifact_supply_chain(&req).unwrap_err();
        assert!(matches!(err, SupplyChainError::MissingBundle { .. }));
    }

    #[test]
    fn rejects_slsa_provenance_subject_digest_mismatch() {
        let fx = create_synthetic_fixture(
            "https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
            DEFAULT_OIDC_ISSUER,
        );
        let err = verify_slsa_provenance(
            "0000000000000000000000000000000000000000000000000000000000000000",
            &fx.provenance_path,
            Some(&fx.provenance_bundle_path),
            &VerifyPolicy {
                trust_root_json: Some(fx.trust_root_json),
                ..VerifyPolicy::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, SupplyChainError::ProvenanceInvalid(_)));
    }

    #[test]
    fn rejects_unsigned_slsa_provenance() {
        let fx = create_synthetic_fixture(
            "https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
            DEFAULT_OIDC_ISSUER,
        );
        fs::remove_file(&fx.provenance_bundle_path).unwrap();
        let (_, _, sha256) = compute_sha256(&fx.artifact_path).unwrap();
        let policy = VerifyPolicy {
            trust_root_json: Some(fx.trust_root_json),
            ..VerifyPolicy::default()
        };
        assert!(matches!(
            verify_slsa_provenance(&sha256, &fx.provenance_path, None, &policy),
            Err(SupplyChainError::MissingBundle { .. })
        ));
    }

    #[test]
    fn release_identity_is_pinned_to_exact_tag() {
        let re = Regex::new(&release_identity_regexp_for_tag("0.5.0")).unwrap();
        let prefix = "https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/";
        assert!(re.is_match(&format!("{prefix}v0.5.0")));
        assert!(!re.is_match(&format!("{prefix}v0.5.1")));
        assert!(!re.is_match(&format!("{prefix}v0x5x0")));
        assert!(!re.is_match(&format!("{prefix}v0.5.0-rc1")));
    }
}
