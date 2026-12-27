use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tachyk_wal::format::SnapshotEntry;
use tachyk_wal::{
    KmsError, KmsProvider, VaultTransitConfig, VaultTransitKms, Wal, WalConfig, kms_from_lookup,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct MockVaultState {
    expected_token: String,
    expected_namespace: Option<String>,
    mount: String,
    active_version: u32,
    keys: HashMap<u32, [u8; 32]>,
    encrypt_calls: AtomicU64,
    decrypt_calls: AtomicU64,
}

impl MockVaultState {
    fn new(token: &str, namespace: Option<&str>, mount: &str) -> Self {
        let mut keys = HashMap::new();
        keys.insert(1, [0x41; 32]);
        Self {
            expected_token: token.to_string(),
            expected_namespace: namespace.map(|s| s.to_string()),
            mount: mount.to_string(),
            active_version: 1,
            keys,
            encrypt_calls: AtomicU64::new(0),
            decrypt_calls: AtomicU64::new(0),
        }
    }

    fn rotate(&mut self, new_key: [u8; 32]) -> u32 {
        self.active_version += 1;
        self.keys.insert(self.active_version, new_key);
        self.active_version
    }
}

async fn spawn_mock_vault(
    state: Arc<Mutex<MockVaultState>>,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let mut buf = Vec::with_capacity(2048);
                        let mut tmp = [0u8; 1024];
                        let header_end = loop {
                            let Ok(n) = stream.read(&mut tmp).await else { return };
                            if n == 0 { return; }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut lines = head.lines();
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");

                        let mut content_len = 0usize;
                        let mut token = String::new();
                        let mut namespace: Option<String> = None;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                match k.trim().to_ascii_lowercase().as_str() {
                                    "content-length" => {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                    "x-vault-token" => {
                                        token = v.trim().to_string();
                                    }
                                    "x-vault-namespace" => {
                                        namespace = Some(v.trim().to_string());
                                    }
                                    _ => {}
                                }
                            }
                        }

                        while buf.len() < header_end + content_len {
                            let Ok(n) = stream.read(&mut tmp).await else { return };
                            if n == 0 { break; }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let body = &buf[header_end..header_end + content_len];
                        let (status, resp_json) = handle_vault_request(
                            &st,
                            method,
                            path,
                            &token,
                            namespace.as_deref(),
                            body,
                        );
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                            resp_json.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });

    (addr, stop_tx)
}

fn handle_vault_request(
    state: &Arc<Mutex<MockVaultState>>,
    method: &str,
    path: &str,
    token: &str,
    namespace: Option<&str>,
    body: &[u8],
) -> (&'static str, String) {
    let g = state.lock();
    if method != "POST" {
        return (
            "405 Method Not Allowed",
            r#"{"errors":["method not allowed"]}"#.into(),
        );
    }
    if token != g.expected_token || namespace != g.expected_namespace.as_deref() {
        return (
            "403 Forbidden",
            r#"{"errors":["permission denied"]}"#.into(),
        );
    }

    let enc_prefix = format!("/v1/{}/encrypt/", g.mount);
    let dec_prefix = format!("/v1/{}/decrypt/", g.mount);

    if let Some(_key_name) = path.strip_prefix(&enc_prefix) {
        let v: serde_json::Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return ("400 Bad Request", r#"{"errors":["bad json"]}"#.into()),
        };
        let pt_b64 = v["plaintext"].as_str().unwrap_or("");
        let mut pt = match B64.decode(pt_b64) {
            Ok(b) => b,
            Err(_) => return ("400 Bad Request", r#"{"errors":["bad base64"]}"#.into()),
        };
        let ver = g.active_version;
        let kek = g.keys[&ver];
        let nonce_bytes = [ver as u8; NONCE_LEN];
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &kek).unwrap());
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::empty(),
            &mut pt,
        )
        .unwrap();
        let mut blob = Vec::with_capacity(NONCE_LEN + pt.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&pt);
        let ct = format!("vault:v{ver}:{}", B64.encode(&blob));
        g.encrypt_calls.fetch_add(1, Ordering::Relaxed);
        return (
            "200 OK",
            serde_json::json!({ "data": { "ciphertext": ct } }).to_string(),
        );
    }

    if let Some(_key_name) = path.strip_prefix(&dec_prefix) {
        let v: serde_json::Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return ("400 Bad Request", r#"{"errors":["bad json"]}"#.into()),
        };
        let ct = v["ciphertext"].as_str().unwrap_or("");
        let mut segs = ct.splitn(3, ':');
        let prefix = segs.next().unwrap_or("");
        let ver_str = segs.next().unwrap_or("");
        let payload_b64 = segs.next().unwrap_or("");
        if prefix != "vault" {
            return (
                "400 Bad Request",
                r#"{"errors":["invalid ciphertext"]}"#.into(),
            );
        }
        let ver: u32 = match ver_str.strip_prefix('v').and_then(|s| s.parse().ok()) {
            Some(n) => n,
            None => {
                return (
                    "400 Bad Request",
                    r#"{"errors":["bad key version"]}"#.into(),
                );
            }
        };
        let Some(&kek) = g.keys.get(&ver) else {
            return (
                "400 Bad Request",
                r#"{"errors":["unknown key version"]}"#.into(),
            );
        };
        let mut blob = match B64.decode(payload_b64) {
            Ok(b) if b.len() > NONCE_LEN => b,
            _ => {
                return (
                    "400 Bad Request",
                    r#"{"errors":["corrupt ciphertext"]}"#.into(),
                );
            }
        };
        let nonce_bytes: [u8; NONCE_LEN] = blob[..NONCE_LEN].try_into().unwrap();
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &kek).unwrap());
        let Ok(pt) = key.open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::empty(),
            &mut blob[NONCE_LEN..],
        ) else {
            return (
                "400 Bad Request",
                r#"{"errors":["decryption failed"]}"#.into(),
            );
        };
        g.decrypt_calls.fetch_add(1, Ordering::Relaxed);
        return (
            "200 OK",
            serde_json::json!({ "data": { "plaintext": B64.encode(pt) } }).to_string(),
        );
    }

    ("404 Not Found", r#"{"errors":["unsupported path"]}"#.into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_transit_wal_snapshot_rotation_and_recovery_e2e() {
    let vault_state = Arc::new(Mutex::new(MockVaultState::new(
        "s.bank-token-123",
        Some("banking/prod"),
        "transit-prod",
    )));
    let (addr, stop_tx) = spawn_mock_vault(Arc::clone(&vault_state)).await;

    let mut cfg = VaultTransitConfig::new(&addr, "s.bank-token-123", "tachyk-wal");
    cfg.mount = "transit-prod".into();
    cfg.namespace = Some("banking/prod".into());
    let kms: Arc<dyn KmsProvider> = Arc::new(VaultTransitKms::new(cfg.clone()).unwrap());

    // Direct wrap under v1 before rotation.
    let raw_dek = [0x77; 32];
    let wrapped_v1 = kms.wrap_dek(&raw_dek).unwrap();
    assert!(
        String::from_utf8_lossy(&wrapped_v1.ciphertext).starts_with("vault:v1:"),
        "expected vault:v1 ciphertext"
    );

    let dir = tempfile::tempdir().unwrap();
    let wal_cfg = WalConfig {
        enable_io_uring: false,
        kms: Some(Arc::clone(&kms)),
        ..WalConfig::default()
    };

    // 1. Open WAL encrypted via Vault Transit (v1) and write 10 records.
    let (wal, initial) = Wal::open(dir.path(), wal_cfg.clone()).unwrap();
    assert!(wal.runtime_info().encrypted);
    assert_eq!(initial.wal_records.len(), 0);

    let mut snap_entries = Vec::new();
    for i in 1u64..=10 {
        let k = Bytes::from(format!("/accounts/{i}"));
        let v = Bytes::from(format!("balance-secret-{i}"));
        let tok = wal.append_put(i, k.clone(), v.clone()).unwrap();
        wal.wait_durable(tok.revision).await.unwrap();
        snap_entries.push(SnapshotEntry {
            key: k,
            value: v,
            create_revision: i,
            mod_revision: i,
            version: 1,
        });
    }

    // Verify raw WAL on disk is encrypted and carries Vault v1 wrapped DEK.
    let raw_wal = std::fs::read(dir.path().join(tachyk_wal::WAL_FILENAME)).unwrap();
    assert!(
        !raw_wal
            .windows(b"balance-secret-1".len())
            .any(|w| w == b"balance-secret-1"),
        "plaintext must not appear on disk"
    );
    assert!(
        raw_wal
            .windows(b"vault:v1:".len())
            .any(|w| w == b"vault:v1:"),
        "WAL header must store Vault v1 wrapped DEK"
    );

    // 2. Rotate Vault Transit key from v1 -> v2.
    let new_ver = vault_state.lock().rotate([0x82; 32]);
    assert_eq!(new_ver, 2);

    // Old v1-wrapped DEK still unwraps cleanly after rotation.
    assert_eq!(kms.unwrap_dek(&wrapped_v1).unwrap().as_bytes(), &raw_dek);

    // 3. Take encrypted snapshot (wrapped under v2) and append 5 more records (new WAL segment under v2).
    wal.write_snapshot(10, snap_entries).unwrap();
    for i in 11u64..=15 {
        let k = Bytes::from(format!("/accounts/{i}"));
        let v = Bytes::from(format!("balance-secret-{i}"));
        let tok = wal.append_put(i, k, v).unwrap();
        wal.wait_durable(tok.revision).await.unwrap();
    }

    let raw_snap = std::fs::read(dir.path().join(tachyk_wal::SNAPSHOT_FILENAME)).unwrap();
    assert!(
        raw_snap
            .windows(b"vault:v2:".len())
            .any(|w| w == b"vault:v2:"),
        "snapshot header must store Vault v2 wrapped DEK"
    );

    // Drop WAL to simulate process restart.
    drop(wal);

    // 4. Reopen with a brand-new VaultTransitKms client and verify full restart recovery.
    let kms2: Arc<dyn KmsProvider> = Arc::new(VaultTransitKms::new(cfg).unwrap());
    let (_wal2, recovered) = Wal::open(
        dir.path(),
        WalConfig {
            enable_io_uring: false,
            kms: Some(kms2),
            ..WalConfig::default()
        },
    )
    .unwrap();

    let snap = recovered.snapshot.expect("recovered snapshot");
    assert_eq!(snap.snapshot_rev, 10);
    assert_eq!(snap.entries.len(), 10);
    assert_eq!(recovered.wal_records.len(), 5);
    assert_eq!(recovered.stats.recovered_max_rev, 15);
    assert_eq!(
        recovered.wal_records[4].key,
        Bytes::from_static(b"/accounts/15")
    );
    assert_eq!(
        recovered.wal_records[4].value,
        Bytes::from_static(b"balance-secret-15")
    );

    // Confirm Vault was only called for segment/snapshot wrap & unwrap, never per-write!
    let enc_calls = vault_state.lock().encrypt_calls.load(Ordering::Relaxed);
    let dec_calls = vault_state.lock().decrypt_calls.load(Ordering::Relaxed);
    assert!(
        enc_calls <= 6,
        "Vault encrypt must only run on segment/snapshot open, got {enc_calls}"
    );
    assert!(
        dec_calls >= 3,
        "Vault decrypt should have unwrapped direct DEK + snapshot + WAL, got {dec_calls}"
    );

    let _ = stop_tx.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_transit_rejects_bad_token_and_namespace() {
    let vault_state = Arc::new(Mutex::new(MockVaultState::new(
        "s.valid-token",
        Some("org/vault"),
        "transit",
    )));
    let (addr, stop_tx) = spawn_mock_vault(vault_state).await;

    // Bad token
    let mut bad_tok = VaultTransitConfig::new(&addr, "s.wrong-token", "tachyk-wal");
    bad_tok.namespace = Some("org/vault".into());
    let kms_bad_tok = VaultTransitKms::new(bad_tok).unwrap();
    let err = kms_bad_tok.wrap_dek(&[0x11; 32]).unwrap_err();
    assert!(matches!(err, KmsError::Provider(msg) if msg.contains("403")));

    // Missing namespace
    let bad_ns = VaultTransitConfig::new(&addr, "s.valid-token", "tachyk-wal");
    let kms_bad_ns = VaultTransitKms::new(bad_ns).unwrap();
    let err = kms_bad_ns.wrap_dek(&[0x11; 32]).unwrap_err();
    assert!(matches!(err, KmsError::Provider(msg) if msg.contains("403")));

    let _ = stop_tx.send(());
}

#[test]
fn kms_from_lookup_selects_none_local_and_vault() {
    // Unset -> None
    assert!(kms_from_lookup(|_| None).unwrap().is_none());

    // Local hex
    let local_hex = kms_from_lookup(|k| match k {
        "TACHYK_KMS_PROVIDER" => Some("local".into()),
        "TACHYK_KMS_LOCAL_KEY_ID" => Some("kek-env-1".into()),
        "TACHYK_KMS_LOCAL_KEY_HEX" => Some("11".repeat(32)),
        _ => None,
    })
    .unwrap()
    .expect("local kms");
    assert_eq!(local_hex.key_id(), "kek-env-1");
    let wrapped = local_hex.wrap_dek(&[0xAB; 32]).unwrap();
    assert_eq!(
        local_hex.unwrap_dek(&wrapped).unwrap().as_bytes(),
        &[0xAB; 32]
    );

    // Vault config parsed cleanly
    let vault = kms_from_lookup(|k| match k {
        "TACHYK_KMS_PROVIDER" => Some("vault".into()),
        "TACHYK_VAULT_ADDR" => Some("http://127.0.0.1:8200".into()),
        "TACHYK_VAULT_TOKEN" => Some("s.test".into()),
        "TACHYK_VAULT_KEY" => Some("tachyk-wal".into()),
        "TACHYK_VAULT_MOUNT" => Some("custom-transit".into()),
        "TACHYK_VAULT_TIMEOUT_SECS" => Some("3".into()),
        _ => None,
    })
    .unwrap()
    .expect("vault kms");
    assert_eq!(vault.key_id(), "tachyk-wal");

    // Missing required Vault var returns error
    let missing = kms_from_lookup(|k| match k {
        "TACHYK_KMS_PROVIDER" => Some("vault".into()),
        "TACHYK_VAULT_ADDR" => Some("http://127.0.0.1:8200".into()),
        _ => None,
    });
    assert!(missing.is_err());
}
