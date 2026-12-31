//! Node image signature policy (Decision 018 layer 2).
//!
//! Images under ghcr.io/tachyk/ require a Cosign signature from the tachyk
//! container workflow before the node unpacks them. Other registries are
//! allowed without a signature unless a policy file requires one.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use tachyk_security::supply_chain::{VerifyPolicy, verify_sigstore_bundle};

pub const DEFAULT_TACHYK_IMAGE_IDENTITY: &str = r"^https://github\.com/tachyk/tachyk/\.github/workflows/container\.yml@refs/(heads/main|tags/v.+)$";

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

#[derive(Debug, Deserialize)]
struct SignatureManifest {
    #[serde(default)]
    layers: Vec<SignatureLayer>,
}

#[derive(Debug, Deserialize)]
struct SignatureLayer {
    #[serde(default)]
    digest: String,
    #[serde(default)]
    annotations: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct SimpleSigningPayload {
    critical: SimpleSigningCritical,
}

#[derive(Debug, Deserialize)]
struct SimpleSigningCritical {
    image: SimpleSigningImage,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Deserialize)]
struct SimpleSigningImage {
    #[serde(rename = "docker-manifest-digest")]
    docker_manifest_digest: String,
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

pub fn signature_tag(digest: &str) -> Result<String, String> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("unsupported image digest {digest}"))?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid image digest {digest}"));
    }
    Ok(format!("sha256-{hex}.sig"))
}

pub struct SignatureMaterial {
    pub payload_digest: String,
    pub bundle_json: String,
}

pub fn signature_material(manifest_bytes: &[u8]) -> Result<Vec<SignatureMaterial>, String> {
    let manifest: SignatureManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("invalid Cosign signature manifest: {e}"))?;
    let mut out = Vec::new();
    for layer in manifest.layers {
        let Some(bundle) = layer.annotations.get("dev.sigstore.cosign/bundle") else {
            continue;
        };
        let bundle_json = decode_bundle(bundle)?;
        out.push(SignatureMaterial {
            payload_digest: layer.digest,
            bundle_json,
        });
    }
    if out.is_empty() {
        return Err("Cosign signature manifest has no Sigstore bundle".to_string());
    }
    Ok(out)
}

fn decode_bundle(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.starts_with('{') {
        return Ok(trimmed.to_string());
    }
    let decoded = B64
        .decode(trimmed)
        .map_err(|e| format!("invalid Cosign bundle annotation: {e}"))?;
    String::from_utf8(decoded).map_err(|e| format!("Cosign bundle annotation is not UTF-8: {e}"))
}

pub fn verify_payload_digest(payload: &[u8], image_digest: &str) -> Result<(), String> {
    let parsed: SimpleSigningPayload = serde_json::from_slice(payload)
        .map_err(|e| format!("invalid Cosign signing payload: {e}"))?;
    if parsed.critical.kind != "cosign container image signature" {
        return Err("Cosign payload is not a container image signature".to_string());
    }
    if parsed.critical.image.docker_manifest_digest != image_digest {
        return Err("Cosign payload digest does not match the image manifest".to_string());
    }
    Ok(())
}

pub fn verify_bundle_for_payload(
    payload_path: &Path,
    bundle_json: &str,
    identity_regexp: &str,
) -> Result<(), String> {
    let bundle_path = payload_path.with_extension("sigstore.json");
    fs::write(&bundle_path, bundle_json).map_err(|e| format!("write signature bundle: {e}"))?;
    let policy = VerifyPolicy {
        identity_regexp: identity_regexp.to_string(),
        oidc_issuer: tachyk_security::supply_chain::DEFAULT_OIDC_ISSUER.to_string(),
        trust_root_json: None,
    };
    let result = verify_sigstore_bundle(payload_path, &bundle_path, &policy)
        .map(|_| ())
        .map_err(|e| format!("Cosign image signature verification failed: {e}"));
    let _ = fs::remove_file(&bundle_path);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn payload_must_name_the_image_digest() {
        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let payload = format!(
            r#"{{"critical":{{"identity":{{"docker-reference":"ghcr.io/tachyk/tachyk"}},"image":{{"docker-manifest-digest":"{digest}"}},"type":"cosign container image signature"}},"optional":null}}"#
        );
        assert!(verify_payload_digest(payload.as_bytes(), digest).is_ok());
        let other = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        assert!(verify_payload_digest(payload.as_bytes(), other).is_err());
    }

    #[test]
    fn signature_tag_rejects_non_sha256() {
        assert!(signature_tag("sha256:zz").is_err());
        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(
            signature_tag(digest).unwrap(),
            "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.sig"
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
}
