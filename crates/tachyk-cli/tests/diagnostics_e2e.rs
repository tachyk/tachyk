//! End-to-end tests for `tachyk doctor` and `tachyk support-bundle`.

use flate2::read::GzDecoder;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;

fn tachyk_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
}

fn run(args: &[&str]) -> Output {
    Command::new(tachyk_bin())
        .args(args)
        .env_remove("TACHYK_DATA_DIR")
        .env_remove("NO_COLOR")
        .output()
        .expect("run tachyk")
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Extracts every regular file from a .tar.gz archive.
fn extract(archive: &Path) -> BTreeMap<String, Vec<u8>> {
    let file = fs::File::open(archive).expect("open archive");
    let mut tar = tar::Archive::new(GzDecoder::new(file));
    let mut out = BTreeMap::new();
    for entry in tar.entries().expect("entries") {
        let mut entry = entry.expect("entry");
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path().expect("path").to_string_lossy().into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).expect("read entry");
        out.insert(path, data);
    }
    out
}

fn all_bytes(files: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut all = Vec::new();
    for (name, data) in files {
        all.extend_from_slice(name.as_bytes());
        all.push(b'\n');
        all.extend_from_slice(data);
        all.push(b'\n');
    }
    all
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

fn find_check<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("check {id} missing in {report}"))
}

fn private_key_marker(kind: &str) -> String {
    format!("-----BEGIN {kind}-----")
}

#[test]
fn doctor_json_reports_host_checks() {
    let out = run(&["doctor", "--format", "json"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    assert_eq!(report["schema_version"], 1);
    let checks = report["checks"].as_array().expect("checks");
    assert!(checks.len() >= 10, "{stdout}");
    for id in [
        "host.kernel",
        "host.cgroups_v2",
        "host.landlock",
        "host.seccomp",
        "host.secret_memory",
        "host.ebpf",
        "host.overlay",
        "host.erofs",
        "host.ip_forward",
        "host.disk",
        "host.memory",
        "host.port_6443_tcp",
        "host.port_51820_udp",
        "host.wireguard",
        "host.nvidia_cdi",
    ] {
        let c = find_check(&report, id);
        assert!(c["status"].is_string(), "{c}");
    }
    // Host-only run must not include cluster checks.
    assert!(
        !checks
            .iter()
            .any(|c| c["id"].as_str().unwrap_or("").starts_with("cluster."))
    );
    let summary = &report["summary"];
    let total = ["pass", "warn", "fail", "skip"]
        .iter()
        .map(|k| summary[k].as_u64().unwrap_or(0))
        .sum::<u64>();
    assert_eq!(total as usize, checks.len());
    if report["summary"]["fail"].as_u64() == Some(0) {
        assert!(out.status.success(), "{stdout}");
    }
}

#[test]
fn doctor_text_output_and_invalid_format() {
    let out = run(&["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("STATUS"), "{stdout}");
    assert!(stdout.contains("host.kernel"), "{stdout}");
    assert!(stdout.contains("Summary:"), "{stdout}");
    assert!(
        !stdout.contains('\x1b'),
        "piped output must be plain: {stdout}"
    );

    let bad = run(&["doctor", "--format", "yaml"]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unsupported --format"));
}

#[test]
fn doctor_warns_on_certificates_close_to_expiry() {
    let dir = TempDir::new().unwrap();
    let pki = dir.path().join("pki");
    fs::create_dir_all(&pki).unwrap();
    let issued = tachyk_security::issue_pod_certificate_pem(
        "diagnostics-test",
        "default",
        "expiring",
        "default",
        5 * 86_400,
        &Default::default(),
    )
    .expect("issue short-lived certificate");
    fs::write(pki.join("server.crt"), &issued.cert_chain_pem).unwrap();
    fs::write(pki.join("server.key"), &issued.private_key_pem).unwrap();

    let data_dir = dir.path().to_str().unwrap();
    let out = run(&["doctor", "--format", "json", "--data-dir", data_dir]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    let cert = find_check(&report, "cluster.certificate.server.crt");
    assert_eq!(cert["status"], "warn", "expiring certificate must warn");
    assert!(
        cert["summary"].as_str().unwrap().contains("expires in"),
        "warning summary must state the remaining days"
    );
    assert!(
        cert["remediation"].as_str().unwrap().contains("renew"),
        "warning must include a renewal hint"
    );
    assert!(
        out.status.success(),
        "warnings alone must not fail without --strict"
    );

    let strict = run(&["doctor", "--data-dir", data_dir, "--strict"]);
    assert!(!strict.status.success(), "--strict must fail on warnings");
    let text = String::from_utf8_lossy(&strict.stdout);
    assert!(text.contains("WARN"), "{text}");
    assert!(text.contains("hint:"), "{text}");

    // Private key contents never appear in doctor output.
    let key_body: String = issued
        .private_key_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    assert!(!stdout.contains(&key_body));
}

#[test]
fn doctor_passes_long_lived_certificates_and_detects_corrupt_wal() {
    let dir = TempDir::new().unwrap();
    let pki = dir.path().join("pki");
    tachyk_security::init_cluster_certs(&pki).expect("init certs");
    let data_dir = dir.path().to_str().unwrap();
    let out = run(&["doctor", "--format", "json", "--data-dir", data_dir]);
    let report: Value = serde_json::from_slice(&out.stdout).expect("json");
    for name in ["ca.crt", "server.crt", "admin.crt"] {
        let c = find_check(&report, &format!("cluster.certificate.{name}"));
        assert_eq!(c["status"], "pass", "{c}");
    }

    // Corrupt WAL magic.
    fs::write(
        dir.path().join("wal.log"),
        b"NOTAWAL!garbage-garbage-garbage",
    )
    .unwrap();
    let out = run(&["doctor", "--format", "json", "--data-dir", data_dir]);
    let report: Value = serde_json::from_slice(&out.stdout).expect("json");
    let wal = find_check(&report, "cluster.wal_integrity");
    assert_eq!(wal["status"], "fail", "{wal}");
    assert!(wal["remediation"].is_string());
    assert_eq!(out.status.code(), Some(1));
}

fn seed_sensitive_data_dir(dir: &Path) -> Vec<String> {
    let pki = dir.join("pki");
    tachyk_security::init_cluster_certs(&pki).expect("init certs");
    let mut secrets = Vec::new();
    for key in ["ca.key", "server.key", "admin.key", "viewer.key"] {
        let pem = fs::read_to_string(pki.join(key)).unwrap();
        for line in pem.lines() {
            if !line.starts_with("-----") && line.len() >= 16 {
                secrets.push(line.to_string());
            }
        }
    }
    let private_key = fs::read_to_string(pki.join("server.key")).unwrap();
    let log = format!(
        "2026-12-28T01:00:00Z request Authorization: Bearer eyJhbGciOiJFUzI1NiJ9.payload.signature123\n\
         password=hunter2-db-pass\n\
         aws_secret_access_key=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY\n\
         client_secret=oidc-client-secret-value\n\
         webhook_hmac_secret=hmac-shared-secret-value\n\
         peer 10.42.7.19 connected\n\
         embedded key follows\n{private_key}\n"
    );
    fs::write(dir.join("audit.log"), log).unwrap();
    fs::write(
        dir.join("secrets-dump.jsonl"),
        "{\"kind\":\"Secret\",\"metadata\":{\"name\":\"db\"},\"data\":{\"password\":\"c2VjcmV0LXBhc3N3b3JkLWJhc2U2NA==\"},\"stringData\":{\"token\":\"plain-secret-token-value\"}}\n",
    )
    .unwrap();
    fs::write(
        dir.join("secret.yaml.log"),
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: yaml-secret\ndata:\n  api-key: eWFtbC1zZWNyZXQtYXBpLWtleQ==\ntype: Opaque\n",
    )
    .unwrap();
    secrets.extend(
        [
            "eyJhbGciOiJFUzI1NiJ9.payload.signature123",
            "hunter2-db-pass",
            "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY",
            "oidc-client-secret-value",
            "hmac-shared-secret-value",
            "c2VjcmV0LXBhc3N3b3JkLWJhc2U2NA==",
            "plain-secret-token-value",
            "eWFtbC1zZWNyZXQtYXBpLWtleQ==",
        ]
        .into_iter()
        .map(str::to_string),
    );
    secrets
}

#[test]
fn support_bundle_creates_archive_with_valid_manifest() {
    let dir = TempDir::new().unwrap();
    seed_sensitive_data_dir(dir.path());
    let out_path: PathBuf = dir.path().join("out").join("bundle.tar.gz");
    let out = run(&[
        "support-bundle",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--output",
        out_path.to_str().unwrap(),
        "--since",
        "24h",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out_path.is_file());

    let files = extract(&out_path);
    for required in [
        "doctor.json",
        "host.json",
        "cluster.json",
        "certificates.json",
        "storage.json",
        "manifest.json",
        "logs/audit.log",
    ] {
        assert!(
            files.contains_key(required),
            "missing {required}: {:?}",
            files.keys()
        );
    }
    assert!(
        !files.keys().any(|k| k.ends_with(".key")),
        "{:?}",
        files.keys()
    );

    let manifest: Value = serde_json::from_slice(&files["manifest.json"]).expect("manifest json");
    let entries = manifest["files"].as_array().expect("files");
    assert_eq!(entries.len() + 1, files.len());
    for entry in entries {
        let path = entry["path"].as_str().unwrap();
        let data = files
            .get(path)
            .unwrap_or_else(|| panic!("manifest lists missing {path}"));
        assert_eq!(
            entry["sha256"].as_str().unwrap(),
            sha256_hex(data),
            "{path}"
        );
        assert_eq!(
            entry["size_bytes"].as_u64().unwrap(),
            data.len() as u64,
            "{path}"
        );
    }
    let doctor: Value = serde_json::from_slice(&files["doctor.json"]).expect("doctor json");
    assert!(doctor["checks"].is_array());
    let certs: Value = serde_json::from_slice(&files["certificates.json"]).expect("certs json");
    assert_eq!(certs["certificates"].as_array().unwrap().len(), 4);
}

/// Parses and rewrites a JSON bundle member, then updates its manifest entry.
fn rewrite_bundle_json(
    files: &mut BTreeMap<String, Vec<u8>>,
    name: &str,
    edit: impl FnOnce(&mut Value),
) {
    let mut value: Value = serde_json::from_slice(&files[name]).expect("bundle member json");
    edit(&mut value);
    let mut data = serde_json::to_vec_pretty(&value).unwrap();
    data.push(b'\n');
    let mut manifest: Value =
        serde_json::from_slice(&files["manifest.json"]).expect("manifest json");
    let entry = manifest["files"]
        .as_array_mut()
        .expect("manifest files")
        .iter_mut()
        .find(|e| e["path"] == name)
        .expect("manifest entry");
    entry["size_bytes"] = Value::from(data.len());
    entry["sha256"] = Value::from(sha256_hex(&data));
    files.insert(name.to_string(), data);
    files.insert(
        "manifest.json".to_string(),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    );
}

/// Normalizes only the live memory and disk counters, which naturally vary
/// between runs. Every manifest entry is first checked against its own bundle:
/// sizes and checksums of files containing those counters vary with them, so
/// only those derived fields are excluded from the comparison between bundles.
fn normalized_support_bundle(files: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, String> {
    let mut manifest: Value =
        serde_json::from_slice(&files["manifest.json"]).expect("manifest json");
    let entries = manifest["files"].as_array_mut().expect("manifest files");
    let mut listed = Vec::new();
    for entry in entries.iter_mut() {
        let path = entry["path"].as_str().expect("manifest path").to_string();
        let data = files
            .get(&path)
            .unwrap_or_else(|| panic!("manifest lists missing {path}"));
        assert_eq!(
            entry["size_bytes"].as_u64(),
            Some(data.len() as u64),
            "manifest size of {path}"
        );
        assert_eq!(
            entry["sha256"].as_str(),
            Some(sha256_hex(data).as_str()),
            "manifest checksum of {path}"
        );
        let object = entry.as_object_mut().expect("manifest entry object");
        object.remove("sha256");
        if path == "doctor.json" || path == "host.json" {
            object.remove("size_bytes");
        }
        listed.push(path);
    }
    let expected: Vec<String> = files
        .keys()
        .filter(|name| name.as_str() != "manifest.json")
        .cloned()
        .collect();
    assert_eq!(
        listed, expected,
        "manifest must list every file in sorted order"
    );

    let mut normalized = BTreeMap::new();
    for (name, data) in files {
        let text = String::from_utf8(data.clone()).expect("utf-8 bundle member");
        let text = match name.as_str() {
            "manifest.json" => serde_json::to_string_pretty(&manifest).unwrap(),
            "host.json" => {
                let mut host: Value = serde_json::from_str(&text).expect("host json");
                if let Some(available) = host.get_mut("memory_available_kib")
                    && available.is_u64()
                {
                    *available = Value::from("<available>");
                }
                serde_json::to_string_pretty(&host).unwrap()
            }
            "doctor.json" => {
                let mut doctor: Value = serde_json::from_str(&text).expect("doctor json");
                for check in doctor["checks"].as_array_mut().expect("checks array") {
                    let id = check["id"].as_str().unwrap_or("").to_string();
                    let summary = check["summary"].as_str().unwrap_or("").to_string();
                    let replacement = match id.as_str() {
                        "host.disk" => summary
                            .split_once(" GiB available on ")
                            .filter(|(count, _)| count.parse::<f64>().is_ok())
                            .map(|(_, location)| {
                                format!("<available> GiB available on {location}")
                            }),
                        "host.memory" => summary
                            .split_once(" MiB available of ")
                            .filter(|(count, _)| count.parse::<u64>().is_ok())
                            .map(|(_, total)| format!("<available> MiB available of {total}")),
                        _ => None,
                    };
                    if let Some(replacement) = replacement {
                        check["summary"] = Value::String(replacement);
                    }
                }
                serde_json::to_string_pretty(&doctor).unwrap()
            }
            _ => text,
        };
        normalized.insert(name.clone(), text);
    }
    normalized
}

#[test]
fn support_bundle_is_deterministic() {
    let dir = TempDir::new().unwrap();
    tachyk_security::init_cluster_certs(&dir.path().join("pki")).unwrap();
    let a = dir.path().join("a.tar.gz");
    let b = dir.path().join("b.tar.gz");
    for out in [&a, &b] {
        let res = run(&[
            "support-bundle",
            "--data-dir",
            dir.path().to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
        ]);
        assert!(
            res.status.success(),
            "{}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
    let fa = extract(&a);
    let fb = extract(&b);
    assert_eq!(fa.keys().collect::<Vec<_>>(), fb.keys().collect::<Vec<_>>());
    // Archive metadata is fixed: entry mtimes are zero.
    for archive in [&a, &b] {
        let file = fs::File::open(archive).unwrap();
        let mut tar = tar::Archive::new(GzDecoder::new(file));
        for entry in tar.entries().unwrap() {
            let entry = entry.unwrap();
            assert_eq!(entry.header().mtime().unwrap(), 0);
            assert_eq!(entry.header().uid().unwrap(), 0);
            assert_eq!(entry.header().gid().unwrap(), 0);
        }
    }

    let na = normalized_support_bundle(&fa);
    let nb = normalized_support_bundle(&fb);
    for (name, data) in &na {
        assert_eq!(Some(data), nb.get(name), "{name}");
    }

    // Exercise digit-boundary changes deterministically instead of depending on
    // the host's live resource counters crossing such a boundary during the test.
    let with_counters = |source: &BTreeMap<String, Vec<u8>>, memory: u64, disk: &str| {
        let mut changed = source.clone();
        rewrite_bundle_json(&mut changed, "host.json", |host| {
            host["memory_available_kib"] = Value::from(memory);
        });
        rewrite_bundle_json(&mut changed, "doctor.json", |doctor| {
            for check in doctor["checks"].as_array_mut().unwrap() {
                match check["id"].as_str().unwrap() {
                    "host.memory" => {
                        check["summary"] = Value::from(format!(
                            "{} MiB available of 16384 MiB total",
                            memory / 1024
                        ));
                    }
                    "host.disk" => {
                        check["summary"] = Value::from(format!("{disk} GiB available on /data"));
                    }
                    _ => {}
                }
            }
        });
        changed
    };
    let small = with_counters(&fa, 999_999, "9.9");
    let large = with_counters(&fa, 10_240_000, "10.0");
    for name in ["host.json", "doctor.json"] {
        assert_ne!(small[name].len(), large[name].len(), "{name}");
    }
    let small_manifest: Value = serde_json::from_slice(&small["manifest.json"]).unwrap();
    let large_manifest: Value = serde_json::from_slice(&large["manifest.json"]).unwrap();
    assert_ne!(small_manifest, large_manifest);
    assert_eq!(
        normalized_support_bundle(&small),
        normalized_support_bundle(&large)
    );

    // Changes to stable content must still be detected, including its manifest size.
    let mut stable_change = small.clone();
    rewrite_bundle_json(&mut stable_change, "host.json", |host| {
        host["cpu_count"] = Value::from(123456789u64);
    });
    let before = normalized_support_bundle(&small);
    let after = normalized_support_bundle(&stable_change);
    assert_ne!(before["host.json"], after["host.json"]);
    let mut cluster_change = small.clone();
    rewrite_bundle_json(&mut cluster_change, "cluster.json", |cluster| {
        cluster["extra_field"] = Value::Bool(true);
    });
    assert_ne!(
        before["manifest.json"],
        normalized_support_bundle(&cluster_change)["manifest.json"]
    );

    let mut corrupt = small.clone();
    corrupt.get_mut("host.json").unwrap().push(b' ');
    assert!(
        std::panic::catch_unwind(|| normalized_support_bundle(&corrupt)).is_err(),
        "an incorrect manifest entry must fail"
    );
}

#[test]
fn support_bundle_redacts_private_keys_tokens_and_secret_payloads() {
    let dir = TempDir::new().unwrap();
    let secrets = seed_sensitive_data_dir(dir.path());
    let bundle = dir.path().join("bundle.tar.gz");
    let out = run(&[
        "support-bundle",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "-o",
        bundle.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Inspect both the decompressed archive members and the raw decompressed stream.
    let files = extract(&bundle);
    let mut raw = Vec::new();
    GzDecoder::new(fs::File::open(&bundle).unwrap())
        .read_to_end(&mut raw)
        .unwrap();
    let members = all_bytes(&files);
    for secret in &secrets {
        assert!(
            !contains(&members, secret),
            "a seeded secret leaked into a bundle member"
        );
        assert!(
            !contains(&raw, secret),
            "a seeded secret leaked into the archive stream"
        );
    }
    for marker in [
        private_key_marker("PRIVATE KEY"),
        private_key_marker("EC PRIVATE KEY"),
        private_key_marker("RSA PRIVATE KEY"),
        private_key_marker("OPENSSH PRIVATE KEY"),
    ] {
        assert!(
            !contains(&raw, &marker),
            "private key block leaked: {marker}"
        );
    }
    let audit = String::from_utf8_lossy(&files["logs/audit.log"]);
    assert!(audit.contains("[REDACTED]"), "{audit}");
    assert!(audit.contains("[REDACTED PRIVATE KEY]"), "{audit}");
    let dump = String::from_utf8_lossy(&files["logs/secrets-dump.jsonl"]);
    assert!(dump.contains("[REDACTED]"), "{dump}");

    // --no-redact keeps textual secrets but still removes private keys.
    let plain = dir.path().join("plain.tar.gz");
    let out = run(&[
        "support-bundle",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "-o",
        plain.to_str().unwrap(),
        "--no-redact",
    ]);
    assert!(out.status.success());
    let files = extract(&plain);
    let members = all_bytes(&files);
    assert!(
        contains(&members, "hunter2-db-pass"),
        "--no-redact should keep text secrets"
    );
    for secret in secrets.iter().take(secrets.len() - 8) {
        assert!(
            !contains(&members, secret),
            "private key leaked with --no-redact"
        );
    }
    assert!(!files.keys().any(|k| k.ends_with(".key")));

    // --mask-ips masks the last IPv4 octet.
    let masked = dir.path().join("masked.tar.gz");
    let out = run(&[
        "support-bundle",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "-o",
        masked.to_str().unwrap(),
        "--mask-ips",
    ]);
    assert!(out.status.success());
    let files = extract(&masked);
    let audit = String::from_utf8_lossy(&files["logs/audit.log"]);
    assert!(audit.contains("10.42.7.xxx"), "{audit}");
    assert!(!audit.contains("10.42.7.19"), "{audit}");
}

async fn spawn_api() -> (String, Arc<Store>, TempDir) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_store = store.clone();
    tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(
            listener,
            srv_store,
            HttpShimConfig {
                auth: None,
                ..HttpShimConfig::default()
            },
            std::future::pending(),
        )
        .await;
    });
    (format!("http://{addr}"), store, dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_and_support_bundle_collect_live_api_snapshots_with_redaction() {
    let (base, _store, dir) = spawn_api().await;
    let client = reqwest::Client::new();
    let secret = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "api-secret", "namespace": "default"},
        "type": "Opaque",
        "data": {"password": "YXBpLXNlY3JldC1wYXNzd29yZA=="},
        "stringData": {"token": "api-plain-token-value"}
    });
    let mut created = false;
    for _ in 0..50 {
        if let Ok(resp) = client
            .post(format!("{base}/api/v1/namespaces/default/secrets"))
            .json(&secret)
            .send()
            .await
            && resp.status().is_success()
        {
            created = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(created, "failed to create Secret through the API shim");

    let bin = tachyk_bin();
    let doctor = tokio::task::spawn_blocking({
        let base = base.clone();
        move || {
            Command::new(bin)
                .args(["doctor", "--format", "json", "--api", &base])
                .env_remove("TACHYK_DATA_DIR")
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&doctor.stdout);
    let report: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    for id in ["api.healthz", "api.readyz", "api.metrics"] {
        assert_eq!(find_check(&report, id)["status"], "pass", "{stdout}");
    }
    assert!(find_check(&report, "network.cluster_dns")["status"].is_string());

    let bundle = dir.path().join("api-bundle.tar.gz");
    let res = tokio::task::spawn_blocking({
        let base = base.clone();
        let bundle = bundle.clone();
        move || {
            Command::new(bin)
                .args([
                    "support-bundle",
                    "--api",
                    &base,
                    "-o",
                    bundle.to_str().unwrap(),
                ])
                .env_remove("TACHYK_DATA_DIR")
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let files = extract(&bundle);
    for required in [
        "api/version.json",
        "api/nodes.json",
        "api/pods.json",
        "api/services.json",
        "api/events.json",
        "api/secrets-redacted.json",
        "api/metrics.txt",
    ] {
        assert!(files.contains_key(required), "missing {required}");
    }
    let secrets_snapshot = String::from_utf8_lossy(&files["api/secrets-redacted.json"]);
    assert!(
        secrets_snapshot.contains("api-secret"),
        "redacted Secrets snapshot must keep object names"
    );
    let members = all_bytes(&files);
    for leak in ["YXBpLXNlY3JldC1wYXNzd29yZA==", "api-plain-token-value"] {
        assert!(
            !contains(&members, leak),
            "API Secret payload leaked: {leak}"
        );
    }
}

#[test]
fn support_bundle_rejects_invalid_since() {
    let dir = TempDir::new().unwrap();
    let out = run(&[
        "support-bundle",
        "--since",
        "yesterday",
        "-o",
        dir.path().join("x.tar.gz").to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--since"));
}
