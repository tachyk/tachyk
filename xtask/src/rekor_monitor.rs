//! Public Rekor transparency log monitor (`cargo xtask rekor-monitor`).
//!
//! Queries published GitHub Releases and the public Sigstore Rekor log to verify
//! that every signed release asset (SHA256SUMS, SHA256SUMS-darwin, install.sh)
//! is recorded in Rekor under the pinned GitHub Actions OIDC release workflow
//! identity for a published tag, and fails if any entry carries an unauthorized
//! identity, wrong OIDC issuer, or unpublished tag/branch ref.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::blocking::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::time::Duration;
use x509_parser::prelude::{GeneralName, parse_x509_certificate};

const REKOR_BASE: &str = "https://rekor.sigstore.dev/api/v1";
const EXPECTED_ISSUER: &str = "https://token.actions.githubusercontent.com";
const OID_FULCIO_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
const OID_FULCIO_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";

fn to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_pem_first_block(pem_str: &str) -> Result<Vec<u8>, String> {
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
    B64.decode(&b64)
        .map_err(|e| format!("invalid PEM base64: {e}"))
}

fn parse_der_utf8_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 || bytes[0] != 0x0c {
        return None;
    }
    let (len, offset) = if bytes[1] & 0x80 == 0 {
        (bytes[1] as usize, 2)
    } else {
        let n = (bytes[1] & 0x7f) as usize;
        if n == 0 || n > 4 || bytes.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for &b in &bytes[2..2 + n] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + n)
    };
    if bytes.len() < offset + len {
        return None;
    }
    std::str::from_utf8(&bytes[offset..offset + len])
        .ok()
        .map(ToOwned::to_owned)
}

fn extract_cert_san_and_issuer(pem_bytes: &[u8]) -> Result<(Vec<String>, Option<String>), String> {
    let pem_str =
        std::str::from_utf8(pem_bytes).map_err(|_| "Rekor publicKey is not valid UTF-8 PEM")?;
    let der = decode_pem_first_block(pem_str)?;
    let (_, cert) = parse_x509_certificate(&der).map_err(|e| format!("invalid X.509 cert: {e}"))?;

    let mut uris = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::URI(uri) = name {
                uris.push((*uri).to_string());
            }
        }
    }

    let mut issuer = None;
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == OID_FULCIO_ISSUER_V2
            && let Some(s) = parse_der_utf8_string(ext.value)
        {
            issuer = Some(s);
            break;
        }
    }
    if issuer.is_none() {
        for ext in cert.extensions() {
            if ext.oid.to_id_string() == OID_FULCIO_ISSUER_V1
                && let Ok(s) = std::str::from_utf8(ext.value)
            {
                issuer = Some(s.to_string());
                break;
            }
        }
    }
    Ok((uris, issuer))
}

fn extract_rekor_public_key_b64(body: &Value) -> Option<&str> {
    body.pointer("/spec/signature/publicKey/content")
        .and_then(Value::as_str)
        .or_else(|| {
            body.pointer("/spec/signatures/0/verifier")
                .and_then(Value::as_str)
        })
        .or_else(|| {
            body.pointer("/spec/signatures/0/publicKey")
                .and_then(Value::as_str)
        })
        .or_else(|| body.pointer("/spec/publicKey").and_then(Value::as_str))
}

pub fn run(args: &[String]) -> bool {
    let mut repo = "tachyk/tachyk".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                if let Some(v) = args.get(i + 1) {
                    repo = v.clone();
                    i += 2;
                } else {
                    eprintln!("rekor-monitor: --repo requires a value");
                    return false;
                }
            }
            "--help" | "-h" => {
                println!("usage: cargo xtask rekor-monitor [--repo <owner/repo>]");
                return true;
            }
            other => {
                eprintln!("rekor-monitor: unknown argument {other:?}");
                return false;
            }
        }
    }

    match monitor_repo(&repo) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("rekor-monitor: {e}");
            false
        }
    }
}

fn monitor_repo(repo: &str) -> Result<(), String> {
    let client = Client::builder()
        .user_agent("tachyk-rekor-monitor/1.0")
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("build HTTP client: {e}"))?;

    let token = env::var("GH_TOKEN")
        .or_else(|_| env::var("GITHUB_TOKEN"))
        .ok()
        .filter(|s| !s.is_empty());

    let mut req = client
        .get(format!(
            "https://api.github.com/repos/{repo}/releases?per_page=30"
        ))
        .header("Accept", "application/vnd.github+json");
    if let Some(ref t) = token {
        req = req.bearer_auth(t);
    }
    let releases: Vec<Value> = req
        .send()
        .map_err(|e| format!("fetch GitHub releases: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GitHub releases status: {e}"))?
        .json()
        .map_err(|e| format!("parse GitHub releases JSON: {e}"))?;

    let mut published_tags = BTreeSet::new();
    for rel in &releases {
        if rel.get("draft").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        if let Some(tag) = rel.get("tag_name").and_then(Value::as_str) {
            published_tags.insert(tag.to_string());
        }
    }

    let expected_prefix =
        format!("https://github.com/{repo}/.github/workflows/release.yml@refs/tags/");
    let retroactive_identity = format!(
        "https://github.com/{repo}/.github/workflows/sign-existing-releases.yml@refs/heads/main"
    );
    println!(
        "rekor-monitor: checking {} published release(s) for {repo}",
        published_tags.len()
    );

    let mut anomalies = Vec::new();
    let mut checked_entries = 0usize;

    for rel in &releases {
        if rel.get("draft").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let Some(tag) = rel.get("tag_name").and_then(Value::as_str) else {
            continue;
        };
        let mut assets: BTreeMap<String, String> = BTreeMap::new();
        if let Some(arr) = rel.get("assets").and_then(Value::as_array) {
            for a in arr {
                if let (Some(name), Some(url)) = (
                    a.get("name").and_then(Value::as_str),
                    a.get("browser_download_url").and_then(Value::as_str),
                ) {
                    assets.insert(name.to_string(), url.to_string());
                }
            }
        }

        for name in ["SHA256SUMS", "SHA256SUMS-darwin", "install.sh"] {
            let bundle_name = format!("{name}.sigstore.json");
            let (Some(asset_url), true) = (assets.get(name), assets.contains_key(&bundle_name))
            else {
                continue;
            };
            let asset_bytes = client
                .get(asset_url)
                .send()
                .map_err(|e| format!("download {tag}/{name}: {e}"))?
                .error_for_status()
                .map_err(|e| format!("download status {tag}/{name}: {e}"))?
                .bytes()
                .map_err(|e| format!("read {tag}/{name}: {e}"))?;
            let digest_hex = to_lower_hex(&Sha256::digest(&asset_bytes));

            let uuids: Vec<String> = client
                .post(format!("{REKOR_BASE}/index/retrieve"))
                .json(&serde_json::json!({ "hash": format!("sha256:{digest_hex}") }))
                .send()
                .map_err(|e| format!("Rekor index/retrieve for {tag}/{name}: {e}"))?
                .error_for_status()
                .map_err(|e| format!("Rekor index/retrieve status for {tag}/{name}: {e}"))?
                .json()
                .map_err(|e| format!("parse Rekor index/retrieve for {tag}/{name}: {e}"))?;

            if uuids.is_empty() {
                anomalies.push(format!(
                    "{tag}/{name}: digest {digest_hex} not found in Rekor index"
                ));
                continue;
            }

            for uuid in uuids {
                let entry_map: BTreeMap<String, Value> = client
                    .get(format!("{REKOR_BASE}/log/entries/{uuid}"))
                    .send()
                    .map_err(|e| format!("Rekor entry {uuid}: {e}"))?
                    .error_for_status()
                    .map_err(|e| format!("Rekor entry status {uuid}: {e}"))?
                    .json()
                    .map_err(|e| format!("parse Rekor entry {uuid}: {e}"))?;

                for entry in entry_map.values() {
                    checked_entries += 1;
                    let Some(body_b64) = entry.get("body").and_then(Value::as_str) else {
                        anomalies.push(format!("{tag}/{name} (Rekor {uuid}): missing body"));
                        continue;
                    };
                    let body_bytes = B64
                        .decode(body_b64)
                        .map_err(|e| format!("decode Rekor body {uuid}: {e}"))?;
                    let body: Value = serde_json::from_slice(&body_bytes)
                        .map_err(|e| format!("parse Rekor body JSON {uuid}: {e}"))?;
                    let Some(pub_b64) = extract_rekor_public_key_b64(&body) else {
                        anomalies.push(format!(
                            "{tag}/{name} (Rekor {uuid}): missing publicKey in Rekor entry kind={:?}",
                            body.get("kind").and_then(Value::as_str)
                        ));
                        continue;
                    };
                    let pem_bytes = B64
                        .decode(pub_b64)
                        .map_err(|e| format!("decode Rekor publicKey {uuid}: {e}"))?;
                    let (uris, issuer) = extract_cert_san_and_issuer(&pem_bytes)?;
                    if issuer.as_deref() != Some(EXPECTED_ISSUER) {
                        anomalies.push(format!(
                            "{tag}/{name} (Rekor {uuid}): unexpected OIDC issuer {issuer:?} (URIs={uris:?})"
                        ));
                    }
                    let is_retroactive_legacy = matches!(tag, "v0.1.0" | "v0.2.1" | "v0.3.0")
                        && uris.iter().any(|u| u == &retroactive_identity);
                    if is_retroactive_legacy {
                        continue;
                    }
                    let matched_tag = uris.iter().find_map(|u| u.strip_prefix(&expected_prefix));
                    match matched_tag {
                        None => anomalies.push(format!(
                            "{tag}/{name} (Rekor {uuid}): unexpected signing identity {uris:?}"
                        )),
                        Some(id_tag) if !published_tags.contains(id_tag) => anomalies.push(format!(
                            "{tag}/{name} (Rekor {uuid}): identity tag {id_tag:?} is not a published release tag"
                        )),
                        Some(_) => {}
                    }
                }
            }
        }
    }

    println!(
        "rekor-monitor: verified {checked_entries} Rekor transparency log entry/entries across {} releases.",
        published_tags.len()
    );
    if !anomalies.is_empty() {
        for a in &anomalies {
            eprintln!("rekor-monitor: ANOMALY: {a}");
        }
        return Err(format!("{} anomaly/anomalies detected", anomalies.len()));
    }
    println!("rekor-monitor: no unauthorized Rekor entries detected.");
    Ok(())
}
