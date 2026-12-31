//! Node image signature policy (Decision 018 layer 2).
//!
//! Images under `ghcr.io/tachyk/` require a Cosign v3 Sigstore bundle v0.3
//! signature published as an OCI 1.1 referrer by the tachyk container workflow
//! before the node unpacks them or reuses a cached rootfs. Other registries are
//! allowed without a signature unless a policy file requires one.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use tachyk_security::supply_chain::{VerifyPolicy, verify_sigstore_dsse_bundle};

pub const DEFAULT_TACHYK_IMAGE_IDENTITY: &str = r"^https://github\.com/tachyk/tachyk/\.github/workflows/container\.yml@refs/(heads/main|tags/v.+)$";
pub const SIGSTORE_BUNDLE_MEDIA_PREFIX: &str = "application/vnd.dev.sigstore.bundle";
pub const COSIGN_SIGN_PREDICATE_TYPE: &str = "https://sigstore.dev/cosign/sign/v1";
pub const INTOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
pub const INTOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagePolicyRule {
    pub registry: String,
    pub repository_prefix: String,
    pub require_signature: bool,
    pub identity_regexp: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageSignaturePolicy {
    pub rules: Vec<ImagePolicyRule>,
}

impl Default for ImageSignaturePolicy {
    fn default() -> Self {
        Self {
            rules: vec![ImagePolicyRule {
                registry: "ghcr.io".to_string(),
                repository_prefix: "tachyk/".to_string(),
                require_signature: true,
                identity_regexp: DEFAULT_TACHYK_IMAGE_IDENTITY.to_string(),
            }],
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    rules: Vec<PolicyRuleFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRuleFile {
    registry: String,
    #[serde(default)]
    repository_prefix: String,
    #[serde(default = "default_true")]
    require_signature: bool,
    identity_regexp: Option<String>,
}

fn default_true() -> bool {
    true
}

impl ImageSignaturePolicy {
    pub fn load() -> Result<Self, String> {
        if let Some(path) = std::env::var_os("TACHYK_IMAGE_POLICY") {
            return Self::from_file(Path::new(&path));
        }
        let path = PathBuf::from("/etc/tachyk/image-policy.json");
        match fs::symlink_metadata(&path) {
            Ok(_) => Self::from_file(&path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("read image policy {}: {e}", path.display())),
        }
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw =
            fs::read(path).map_err(|e| format!("read image policy {}: {e}", path.display()))?;
        let parsed: PolicyFile = serde_json::from_slice(&raw)
            .map_err(|e| format!("parse image policy {}: {e}", path.display()))?;
        let mut policy = Self::default();
        for rule in parsed.rules {
            if rule.registry.trim().is_empty() {
                return Err("image policy rule is missing registry".to_string());
            }
            let identity = rule
                .identity_regexp
                .unwrap_or_else(|| DEFAULT_TACHYK_IMAGE_IDENTITY.to_string());
            if rule.require_signature && identity.trim().is_empty() {
                return Err(
                    "image policy rule requires a signature but has an empty identity".to_string(),
                );
            }
            policy.rules.push(ImagePolicyRule {
                registry: rule.registry,
                repository_prefix: rule.repository_prefix,
                require_signature: rule.require_signature,
                identity_regexp: identity,
            });
        }
        Ok(policy)
    }

    pub fn requirement(&self, registry: &str, repository: &str) -> Option<&ImagePolicyRule> {
        self.rules.iter().rev().find(|rule| {
            rule.registry.eq_ignore_ascii_case(registry)
                && repository.starts_with(&rule.repository_prefix)
        })
    }
}

pub fn manifest_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex(&digest))
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Validates a sha256:<64-hex> digest and returns its lowercase hex portion.
pub fn validate_sha256_digest(digest: &str) -> Result<String, String> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("unsupported image digest {digest}"))?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid image digest {digest}"));
    }
    Ok(hex.to_ascii_lowercase())
}

/// Returns the OCI 1.1 Referrers fallback tag (sha256-<64-hex>) for an image digest.
pub fn referrers_tag(digest: &str) -> Result<String, String> {
    let hex = validate_sha256_digest(digest)?;
    Ok(format!("sha256-{hex}"))
}

#[derive(Debug, Deserialize)]
struct ReferrersIndex {
    #[serde(default)]
    manifests: Vec<ReferrerDescriptor>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferrerDescriptor {
    pub digest: String,
    #[serde(default)]
    pub artifact_type: String,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

/// Selects OCI 1.1 referrer descriptors that carry a Cosign Sigstore bundle signature.
pub fn select_signature_referrers(index_bytes: &[u8]) -> Result<Vec<ReferrerDescriptor>, String> {
    let index: ReferrersIndex = serde_json::from_slice(index_bytes)
        .map_err(|e| format!("invalid OCI referrers index: {e}"))?;
    let mut out = Vec::new();
    for desc in index.manifests {
        if !desc.artifact_type.starts_with(SIGSTORE_BUNDLE_MEDIA_PREFIX) {
            continue;
        }
        if let Some(pred) = desc.annotations.get("dev.sigstore.bundle.predicateType")
            && pred != COSIGN_SIGN_PREDICATE_TYPE
        {
            continue;
        }
        validate_sha256_digest(&desc.digest)?;
        out.push(desc);
    }
    if out.is_empty() {
        return Err("OCI referrers index contains no Cosign Sigstore bundle signature".to_string());
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReferrerManifest {
    subject: Option<ReferrerSubject>,
    #[serde(default)]
    layers: Vec<ReferrerLayer>,
}

#[derive(Debug, Deserialize)]
struct ReferrerSubject {
    digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReferrerLayer {
    #[serde(default)]
    media_type: String,
    digest: String,
}

/// Verifies that an OCI referrer manifest targets expected_subject_digest and returns the
/// layer digests whose media type is a Sigstore bundle.
pub fn extract_bundle_layer_digests(
    manifest_bytes: &[u8],
    expected_subject_digest: &str,
) -> Result<Vec<String>, String> {
    let manifest: ReferrerManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("invalid OCI referrer manifest: {e}"))?;
    let subject = manifest
        .subject
        .ok_or_else(|| "OCI referrer manifest is missing subject".to_string())?;
    if !subject.digest.eq_ignore_ascii_case(expected_subject_digest) {
        return Err(format!(
            "OCI referrer manifest subject {} does not match image digest {}",
            subject.digest, expected_subject_digest
        ));
    }
    let mut out = Vec::new();
    for layer in manifest.layers {
        if layer.media_type.starts_with(SIGSTORE_BUNDLE_MEDIA_PREFIX) {
            validate_sha256_digest(&layer.digest)?;
            out.push(layer.digest);
        }
    }
    if out.is_empty() {
        return Err("OCI referrer manifest contains no Sigstore bundle layer".to_string());
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InTotoCosignStatement {
    #[serde(rename = "_type")]
    statement_type: String,
    predicate_type: String,
    #[serde(default)]
    subject: Vec<InTotoSubject>,
}

#[derive(Debug, Deserialize)]
struct InTotoSubject {
    #[serde(default)]
    digest: BTreeMap<String, String>,
}

/// Verifies a Sigstore v0.3 DSSE bundle against identity_regexp and confirms that the signed
/// in-toto v1 Cosign statement binds expected_image_digest.
pub fn verify_cosign_dsse_bundle(
    bundle_json: &str,
    expected_image_digest: &str,
    identity_regexp: &str,
) -> Result<(), String> {
    let expected_hex = validate_sha256_digest(expected_image_digest)?;
    let policy = VerifyPolicy {
        identity_regexp: identity_regexp.to_string(),
        oidc_issuer: tachyk_security::supply_chain::DEFAULT_OIDC_ISSUER.to_string(),
        trust_root_json: None,
    };
    let summary = verify_sigstore_dsse_bundle(bundle_json, &policy)
        .map_err(|e| format!("Cosign image signature verification failed: {e}"))?;
    if summary.payload_type != INTOTO_PAYLOAD_TYPE {
        return Err(format!(
            "unexpected DSSE payloadType {:?} (expected {})",
            summary.payload_type, INTOTO_PAYLOAD_TYPE
        ));
    }
    let stmt: InTotoCosignStatement = serde_json::from_slice(&summary.payload_bytes)
        .map_err(|e| format!("invalid in-toto Cosign statement: {e}"))?;
    if stmt.statement_type != INTOTO_STATEMENT_V1 {
        return Err(format!(
            "unexpected in-toto statement type {:?}",
            stmt.statement_type
        ));
    }
    if stmt.predicate_type != COSIGN_SIGN_PREDICATE_TYPE {
        return Err(format!(
            "unexpected Cosign predicateType {:?} (expected {})",
            stmt.predicate_type, COSIGN_SIGN_PREDICATE_TYPE
        ));
    }
    let matches_digest = stmt.subject.iter().any(|s| {
        s.digest
            .get("sha256")
            .is_some_and(|d| d.eq_ignore_ascii_case(&expected_hex))
    });
    if !matches_digest {
        return Err(format!(
            "Cosign statement subject digest does not match image digest {expected_image_digest}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_IMAGE_DIGEST: &str =
        "sha256:be47cf91bf281ea7cedd71b195fafbf3abcadf3e02b7cb9eb13c6aaae5335fa0";
    const REAL_REFERRERS_INDEX: &str =
        include_str!("../testdata/cosign-v3-real/referrers-index.json");
    const REAL_REFERRER_MANIFEST: &str =
        include_str!("../testdata/cosign-v3-real/referrer-manifest.json");
    const REAL_SIGSTORE_BUNDLE: &str =
        include_str!("../testdata/cosign-v3-real/sigstore-bundle.json");

    #[test]
    fn default_policy_requires_tachyk_images_only() {
        let policy = ImageSignaturePolicy::default();
        let required = policy.requirement("ghcr.io", "tachyk/tachyk").unwrap();
        assert!(required.require_signature);
        assert!(policy.requirement("ghcr.io", "library/alpine").is_none());
        assert!(policy.requirement("docker.io", "library/alpine").is_none());
        assert!(
            policy
                .requirement("registry-1.docker.io", "library/nginx")
                .is_none()
        );
    }

    #[test]
    fn referrers_tag_rejects_non_sha256() {
        assert!(referrers_tag("sha256:zz").is_err());
        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(
            referrers_tag(digest).unwrap(),
            "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
    }

    #[test]
    fn policy_file_can_require_another_registry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        fs::write(
            &path,
            r#"{"rules":[{"registry":"registry.example","repository_prefix":"platform/","require_signature":true,"identity_regexp":"^https://example\\.test/signer$"}]}"#,
        )
        .unwrap();
        let policy = ImageSignaturePolicy::from_file(&path).unwrap();
        let rule = policy
            .requirement("registry.example", "platform/app")
            .unwrap();
        assert!(rule.require_signature);
        assert!(
            policy
                .requirement("ghcr.io", "tachyk/tachyk")
                .unwrap()
                .require_signature
        );
    }

    #[test]
    fn real_published_cosign_v3_referrer_and_bundle_verify() {
        let refs = select_signature_referrers(REAL_REFERRERS_INDEX.as_bytes()).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(
            refs[0].digest,
            manifest_digest(REAL_REFERRER_MANIFEST.as_bytes())
        );

        let layers =
            extract_bundle_layer_digests(REAL_REFERRER_MANIFEST.as_bytes(), REAL_IMAGE_DIGEST)
                .unwrap();
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0], manifest_digest(REAL_SIGSTORE_BUNDLE.as_bytes()));

        verify_cosign_dsse_bundle(
            REAL_SIGSTORE_BUNDLE,
            REAL_IMAGE_DIGEST,
            DEFAULT_TACHYK_IMAGE_IDENTITY,
        )
        .unwrap();
    }

    #[test]
    fn real_bundle_rejects_tampered_image_digest() {
        let wrong_digest =
            "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        assert!(
            extract_bundle_layer_digests(REAL_REFERRER_MANIFEST.as_bytes(), wrong_digest).is_err()
        );
        assert!(
            verify_cosign_dsse_bundle(
                REAL_SIGSTORE_BUNDLE,
                wrong_digest,
                DEFAULT_TACHYK_IMAGE_IDENTITY,
            )
            .is_err()
        );
    }

    #[test]
    fn real_bundle_rejects_wrong_identity() {
        let err = verify_cosign_dsse_bundle(
            REAL_SIGSTORE_BUNDLE,
            REAL_IMAGE_DIGEST,
            r"^https://github\.com/other-org/other-repo/\.github/workflows/container\.yml@refs/heads/main$",
        )
        .unwrap_err();
        assert!(
            err.contains("identity mismatch"),
            "expected identity mismatch, got: {err}"
        );
    }

    #[test]
    fn missing_signature_referrer_is_rejected() {
        let empty = br#"{"schemaVersion":2,"manifests":[]}"#;
        assert!(select_signature_referrers(empty).is_err());

        let provenance_only = br#"{"schemaVersion":2,"manifests":[{"digest":"sha256:51d843ca5cbd4303338f8ff5989e10fd5903d7151bcb605fcff050b36b2c952f","artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json","annotations":{"dev.sigstore.bundle.predicateType":"https://slsa.dev/cosign/other"}}]}"#;
        assert!(select_signature_referrers(provenance_only).is_err());
    }

    #[test]
    fn tampered_bundle_signature_is_rejected() {
        let mut parsed: serde_json::Value = serde_json::from_str(REAL_SIGSTORE_BUNDLE).unwrap();
        parsed["dsseEnvelope"]["signatures"][0]["sig"] = serde_json::Value::String(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        );
        let tampered = serde_json::to_string(&parsed).unwrap();
        assert!(
            verify_cosign_dsse_bundle(&tampered, REAL_IMAGE_DIGEST, DEFAULT_TACHYK_IMAGE_IDENTITY,)
                .is_err()
        );
    }
}
