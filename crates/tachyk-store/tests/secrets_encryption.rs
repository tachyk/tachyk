use std::fs;
use std::path::Path;
use std::sync::Arc;
use tachyk_security::{
    CipherSuite, DEFAULT_SECRETS_PREFIX, EncryptionError, LocalKekProvider, SecretKeyBytes,
    SecretsEncryptor,
};
use tachyk_store::{Store, StoreConfig, StoreError};
use tempfile::TempDir;

fn dir_contains_bytes(dir: &Path, needle: &[u8]) -> bool {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let data = fs::read(&path).unwrap();
            if data.windows(needle.len()).any(|w| w == needle) {
                return true;
            }
        }
    }
    false
}

fn make_encryptor(keys: Vec<(&str, [u8; 32])>, allow_plaintext: bool) -> Arc<SecretsEncryptor> {
    let converted = keys
        .into_iter()
        .map(|(id, bytes)| (id.to_string(), SecretKeyBytes::new(bytes)))
        .collect();
    let provider =
        Arc::new(LocalKekProvider::with_keys("local", converted, CipherSuite::Aes256Gcm).unwrap());
    Arc::new(
        SecretsEncryptor::new(
            vec![provider],
            CipherSuite::Aes256Gcm,
            vec![DEFAULT_SECRETS_PREFIX.to_string()],
            allow_plaintext,
        )
        .unwrap(),
    )
}

#[test]
fn secret_has_zero_plaintext_on_disk_and_reads_back_identically() {
    let dir = TempDir::new().unwrap();
    let enc = make_encryptor(vec![("key-v1", [0x33; 32])], true);
    let secret_key = b"k8s/v1/secrets/prod/payments-db";
    let secret_val = br#"{"kind":"Secret","metadata":{"name":"payments-db"},"data":{"password":"ULTRA_SECRET_TOKEN_9911"}}"#;
    let cm_key = b"k8s/v1/configmaps/prod/app-cfg";
    let cm_val = br#"{"kind":"ConfigMap","data":{"env":"prod"}}"#;

    {
        let store = Store::open(
            dir.path(),
            StoreConfig {
                secrets_encryptor: Some(Arc::clone(&enc)),
                ..StoreConfig::default()
            },
        )
        .unwrap();

        let receipt = store
            .put(secret_key.as_slice(), secret_val.as_slice())
            .unwrap();
        store.put(cm_key.as_slice(), cm_val.as_slice()).unwrap();
        store.wait_durable_blocking(receipt.revision).unwrap();
        store.flush().unwrap();

        // Raw value in store is encrypted envelope.
        let raw = store.get_raw(secret_key).unwrap();
        assert!(SecretsEncryptor::is_encrypted(&raw.value));

        // API read transparently returns exact plaintext.
        let got = store.get(secret_key).unwrap();
        assert_eq!(got.value.as_ref(), secret_val);

        // Non-secret ConfigMap remains unencrypted.
        let cm_raw = store.get_raw(cm_key).unwrap();
        assert!(!SecretsEncryptor::is_encrypted(&cm_raw.value));
    }

    // Hard evidence on disk: ZERO plaintext secret bytes anywhere in WAL or snapshot files.
    assert!(
        !dir_contains_bytes(dir.path(), b"ULTRA_SECRET_TOKEN_9911"),
        "WAL/store on disk must contain ZERO plaintext secret bytes"
    );

    // Reopen from disk and verify transparent recovery.
    let reopened = Store::open(
        dir.path(),
        StoreConfig {
            secrets_encryptor: Some(enc),
            ..StoreConfig::default()
        },
    )
    .unwrap();
    assert_eq!(reopened.get(secret_key).unwrap().value.as_ref(), secret_val);
    let status = reopened.secrets_encryption_status();
    assert!(status.enabled);
    assert_eq!(status.total_secrets, 1);
    assert_eq!(status.encrypted_secrets, 1);
    assert_eq!(status.plaintext_secrets, 0);
    assert_eq!(status.by_key_id.get("key-v1"), Some(&1));
}

#[test]
fn tampered_ciphertext_and_namespace_swap_fail_authentication() {
    let dir = TempDir::new().unwrap();
    let enc = make_encryptor(vec![("key-v1", [0x55; 32])], false);

    let store = Store::open(
        dir.path(),
        StoreConfig {
            secrets_encryptor: Some(Arc::clone(&enc)),
            ..StoreConfig::default()
        },
    )
    .unwrap();

    let key_a = b"k8s/v1/secrets/team-a/creds";
    let key_b = b"k8s/v1/secrets/team-b/creds";
    store
        .put(key_a.as_slice(), br#"{"data":{"k":"c2VjcmV0"}}"#.as_slice())
        .unwrap();
    let ct_a = store.get_raw(key_a).unwrap().value;

    // Transplant ciphertext from team-a into team-b (AAD mismatch).
    store.put_local(key_b.as_slice(), ct_a.clone()).unwrap();
    let err = store.get_checked(key_b).unwrap_err();
    assert!(matches!(
        err,
        StoreError::Encryption(EncryptionError::AuthenticationFailed)
    ));
    assert!(store.get(key_b).is_none());

    // Tamper with ciphertext bytes directly.
    let mut bad = ct_a.to_vec();
    let idx = bad.len() - 3;
    bad[idx] = if bad[idx] == b'Z' { b'Y' } else { b'Z' };
    store.put_local(key_a.as_slice(), bad).unwrap();
    assert!(store.get_checked(key_a).is_err());
}

#[test]
fn zero_downtime_key_rotation_from_plaintext_and_v1_to_v2() {
    let dir = TempDir::new().unwrap();
    let legacy_key = b"k8s/v1/secrets/default/legacy-plain";
    let legacy_val = br#"{"data":{"pw":"LEGACY_PLAINTEXT_PW_77"}}"#;
    let v1_key = b"k8s/v1/secrets/default/v1-encrypted";
    let v1_val = br#"{"data":{"pw":"V1_ENCRYPTED_PW_88"}}"#;

    // Phase 1: Write a legacy plaintext secret (encryption disabled).
    {
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        store
            .put(legacy_key.as_slice(), legacy_val.as_slice())
            .unwrap();
        store.flush().unwrap();
    }
    assert!(dir_contains_bytes(dir.path(), b"LEGACY_PLAINTEXT_PW_77"));

    // Phase 2: Enable key-v1 and write a second secret; legacy secret stays readable.
    {
        let enc_v1 = make_encryptor(vec![("key-v1", [0x11; 32])], true);
        let store = Store::open(
            dir.path(),
            StoreConfig {
                secrets_encryptor: Some(enc_v1),
                ..StoreConfig::default()
            },
        )
        .unwrap();
        assert_eq!(store.get(legacy_key).unwrap().value.as_ref(), legacy_val);
        store.put(v1_key.as_slice(), v1_val.as_slice()).unwrap();
        store.flush().unwrap();
    }

    // Phase 3: Rotate to key-v2 (with key-v1 as fallback), run zero-downtime rotate.
    {
        let enc_v2 = make_encryptor(vec![("key-v2", [0x22; 32]), ("key-v1", [0x11; 32])], true);
        let store = Store::open(
            dir.path(),
            StoreConfig {
                secrets_encryptor: Some(enc_v2),
                ..StoreConfig::default()
            },
        )
        .unwrap();

        // Both secrets readable before rotation.
        assert_eq!(store.get(legacy_key).unwrap().value.as_ref(), legacy_val);
        assert_eq!(store.get(v1_key).unwrap().value.as_ref(), v1_val);

        let report = store.rotate_encrypted_secrets().unwrap();
        assert_eq!(report.primary_key_id, "key-v2");
        assert_eq!(report.total_scanned, 2);
        assert_eq!(report.rotated_count, 2);
        assert_eq!(report.already_current_count, 0);
        assert_eq!(report.remaining_plaintext, 0);
    }

    // Hard evidence: ZERO legacy plaintext bytes remain on disk after rotation + compaction.
    assert!(
        !dir_contains_bytes(dir.path(), b"LEGACY_PLAINTEXT_PW_77"),
        "legacy plaintext secret must be purged from disk after rotation"
    );
    assert!(!dir_contains_bytes(dir.path(), b"V1_ENCRYPTED_PW_88"));

    // Phase 4: Drop key-v1 completely and disable plaintext fallback; everything still reads cleanly!
    {
        let enc_v2_only = make_encryptor(vec![("key-v2", [0x22; 32])], false);
        let store = Store::open(
            dir.path(),
            StoreConfig {
                secrets_encryptor: Some(enc_v2_only),
                ..StoreConfig::default()
            },
        )
        .unwrap();
        assert_eq!(store.get(legacy_key).unwrap().value.as_ref(), legacy_val);
        assert_eq!(store.get(v1_key).unwrap().value.as_ref(), v1_val);
        let status = store.secrets_encryption_status();
        assert_eq!(status.encrypted_secrets, 2);
        assert_eq!(status.plaintext_secrets, 0);
        assert_eq!(status.by_key_id.get("key-v2"), Some(&2));
        assert_eq!(status.by_key_id.get("key-v1"), None);
    }
}
