use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Default embedded Ed25519 public key (32 bytes) used for offline license verification.
pub const DEFAULT_PUBLIC_KEY_B64: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

#[derive(Debug, Error)]
pub enum LicenseError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid base64 encoding: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid Ed25519 key or signature")]
    InvalidCrypto,
    #[error("license signature verification failed")]
    SignatureMismatch,
    #[error("license expired at unix timestamp {0}")]
    Expired(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseTier {
    Community,
    Pro,
    Enterprise,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicensePayload {
    pub org: String,
    pub tier: LicenseTier,
    pub features: Vec<String>,
    pub max_nodes: u32,
    /// Expiration time as Unix timestamp in seconds.
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedLicense {
    /// Canonical JSON bytes of `LicensePayload`, base64-encoded.
    pub payload_b64: String,
    /// 64-byte Ed25519 signature over `payload_b64`, base64-encoded.
    pub signature_b64: String,
}

pub fn generate_keypair_bytes(seed: [u8; 32]) -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    (sk, vk)
}

pub fn sign_license(
    payload: &LicensePayload,
    signing_key: &SigningKey,
) -> Result<SignedLicense, LicenseError> {
    let raw = serde_json::to_vec(payload)?;
    let payload_b64 = B64.encode(&raw);
    let sig = signing_key.sign(payload_b64.as_bytes());
    Ok(SignedLicense {
        payload_b64,
        signature_b64: B64.encode(sig.to_bytes()),
    })
}

pub fn verify_license_with_key(
    signed: &SignedLicense,
    verifying_key: &VerifyingKey,
    now_unix: u64,
) -> Result<LicensePayload, LicenseError> {
    let sig_bytes = B64.decode(&signed.signature_b64)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| LicenseError::InvalidCrypto)?;
    verifying_key
        .verify(signed.payload_b64.as_bytes(), &sig)
        .map_err(|_| LicenseError::SignatureMismatch)?;

    let raw = B64.decode(&signed.payload_b64)?;
    let payload: LicensePayload = serde_json::from_slice(&raw)?;
    if payload.expires_at <= now_unix {
        return Err(LicenseError::Expired(payload.expires_at));
    }
    Ok(payload)
}

pub fn verify_license_file(
    path: &Path,
    pubkey_b64: Option<&str>,
) -> Result<LicensePayload, LicenseError> {
    let raw = fs::read_to_string(path)?;
    let signed: SignedLicense = serde_json::from_str(&raw)?;
    let key_b64 = pubkey_b64.unwrap_or(DEFAULT_PUBLIC_KEY_B64);
    let key_bytes = B64.decode(key_b64)?;
    let key_arr: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| LicenseError::InvalidCrypto)?;
    let vk = VerifyingKey::from_bytes(&key_arr).map_err(|_| LicenseError::InvalidCrypto)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    verify_license_with_key(&signed, &vk, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn license_verify_accepts_valid_and_rejects_tampered_or_expired() {
        let (sk, vk) = generate_keypair_bytes([7u8; 32]);
        let payload = LicensePayload {
            org: "Acme Corp".to_string(),
            tier: LicenseTier::Enterprise,
            features: vec!["federation".to_string(), "tamper-audit".to_string()],
            max_nodes: 500,
            expires_at: 2_000_000_000,
        };
        let signed = sign_license(&payload, &sk).unwrap();

        // 1. Valid
        let verified = verify_license_with_key(&signed, &vk, 1_800_000_000).unwrap();
        assert_eq!(verified, payload);

        // 2. Expired
        let exp = verify_license_with_key(&signed, &vk, 2_000_000_001);
        assert!(matches!(exp, Err(LicenseError::Expired(2_000_000_000))));

        // 3. Tampered payload
        let mut tampered_payload = payload.clone();
        tampered_payload.max_nodes = 999_999;
        let tampered = SignedLicense {
            payload_b64: B64.encode(serde_json::to_vec(&tampered_payload).unwrap()),
            signature_b64: signed.signature_b64,
        };
        let bad = verify_license_with_key(&tampered, &vk, 1_800_000_000);
        assert!(matches!(bad, Err(LicenseError::SignatureMismatch)));
    }
}
