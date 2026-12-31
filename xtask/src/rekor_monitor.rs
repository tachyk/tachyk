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
    let mut report: Option<String> = None;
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
            "--report" => {
                if let Some(v) = args.get(i + 1) {
                    report = Some(v.clone());
                    i += 2;
                } else {
                    eprintln!("rekor-monitor: --report requires a value");
                    return false;
                }
            }
            "--help" | "-h" => {
                println!(
                    "usage: cargo xtask rekor-monitor [--repo <owner/repo>] [--report <path>]"
                );
                return true;
            }
            other => {
                eprintln!("rekor-monitor: unknown argument {other:?}");
                return false;
            }
        }
    }

    let published = monitor_repo(&repo);
    let identity = monitor_identities(&repo, report.as_deref());
    let mut failed = false;
    if let Err(e) = published {
        eprintln!("rekor-monitor: {e}");
        failed = true;
    }
    match identity {
        Ok(anomalies) if anomalies.is_empty() => {}
        Ok(anomalies) => {
            for a in &anomalies {
                eprintln!("rekor-monitor: ANOMALY: {a}");
            }
            eprintln!(
                "rekor-monitor: {} identity anomaly/anomalies detected",
                anomalies.len()
            );
            failed = true;
        }
        Err(e) => {
            eprintln!("rekor-monitor: {e}");
            failed = true;
        }
    }
    !failed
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

            let entry_refs: Vec<String> = client
                .post(format!("{REKOR_BASE}/index/retrieve"))
                .json(&serde_json::json!({ "hash": format!("sha256:{digest_hex}") }))
                .send()
                .map_err(|e| format!("Rekor index/retrieve for {tag}/{name}: {e}"))?
                .error_for_status()
                .map_err(|e| format!("Rekor index/retrieve status for {tag}/{name}: {e}"))?
                .json()
                .map_err(|e| format!("parse Rekor index/retrieve for {tag}/{name}: {e}"))?;

            if entry_refs.is_empty() {
                anomalies.push(format!(
                    "{tag}/{name}: digest {digest_hex} not found in Rekor index"
                ));
                continue;
            }

            for entry_ref in entry_refs {
                let entry_map: BTreeMap<String, Value> = client
                    .get(format!("{REKOR_BASE}/log/entries/{entry_ref}"))
                    .send()
                    .map_err(|e| format!("Rekor entry: {e}"))?
                    .error_for_status()
                    .map_err(|e| format!("Rekor entry status: {e}"))?
                    .json()
                    .map_err(|e| format!("parse Rekor entry: {e}"))?;

                for entry in entry_map.values() {
                    checked_entries += 1;
                    let Some(body_b64) = entry.get("body").and_then(Value::as_str) else {
                        anomalies.push(format!("{tag}/{name}: missing body"));
                        continue;
                    };
                    let body_bytes = B64
                        .decode(body_b64)
                        .map_err(|e| format!("decode Rekor body: {e}"))?;
                    let body: Value = serde_json::from_slice(&body_bytes)
                        .map_err(|e| format!("parse Rekor body JSON: {e}"))?;
                    let Some(pub_b64) = extract_rekor_public_key_b64(&body) else {
                        anomalies.push(format!(
                            "{tag}/{name}: missing publicKey in Rekor entry kind={:?}",
                            body.get("kind").and_then(Value::as_str)
                        ));
                        continue;
                    };
                    let pem_bytes = B64
                        .decode(pub_b64)
                        .map_err(|e| format!("decode Rekor publicKey: {e}"))?;
                    let (uris, issuer) = extract_cert_san_and_issuer(&pem_bytes)?;
                    if issuer.as_deref() != Some(EXPECTED_ISSUER) {
                        anomalies.push(format!(
                            "{tag}/{name}: unexpected OIDC issuer {issuer:?} (URIs={uris:?})"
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
                            "{tag}/{name}: unexpected signing identity {uris:?}"
                        )),
                        Some(id_tag) if !published_tags.contains(id_tag) => anomalies.push(format!(
                            "{tag}/{name}: identity tag {id_tag:?} is not a published release tag"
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

fn get_json_retry(client: &Client, url: &str) -> Result<Value, String> {
    let mut delay = 2u64;
    for attempt in 0..6 {
        let resp = client
            .get(url)
            .send()
            .map_err(|e| format!("GET {url}: {e}"))?;
        if resp.status().as_u16() == 429 && attempt < 5 {
            std::thread::sleep(Duration::from_secs(delay));
            delay = (delay * 2).min(30);
            continue;
        }
        return resp
            .error_for_status()
            .map_err(|e| format!("GET {url} status: {e}"))?
            .json()
            .map_err(|e| format!("parse {url}: {e}"));
    }
    Err(format!("GET {url}: rate limited"))
}

fn parse_rfc3339_unix(value: &str) -> Option<i64> {
    let value = value.strip_suffix('Z')?;
    let (date, time) = value.split_once('T')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    let mut t = time.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let minute: i64 = t.next()?.parse().ok()?;
    let second: i64 = t.next()?.parse().ok()?;
    Some(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

struct IdentityFinding {
    subject: String,
    entry_id: String,
    digest: String,
    kind: String,
    status: String,
}

fn github_get(client: &Client, url: &str, token: &Option<String>) -> Result<Value, String> {
    let mut req = client
        .get(url)
        .header("Accept", "application/vnd.github+json");
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    req.send()
        .map_err(|e| format!("GET {url}: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GET {url} status: {e}"))?
        .json()
        .map_err(|e| format!("parse {url}: {e}"))
}

fn list_names(
    client: &Client,
    url: &str,
    token: &Option<String>,
    field: &str,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for page in 1..20 {
        let sep = if url.contains('?') { "&" } else { "?" };
        let value = github_get(
            client,
            &format!("{url}{sep}per_page=100&page={page}"),
            token,
        )?;
        let Some(items) = value.as_array() else {
            return Err(format!("expected array from {url}"));
        };
        if items.is_empty() {
            break;
        }
        for item in items {
            if let Some(name) = item.get(field).and_then(Value::as_str) {
                out.push(name.to_string());
            }
        }
        if items.len() < 100 {
            break;
        }
    }
    Ok(out)
}

fn subject_entry_ids(client: &Client, subject: &str) -> Result<Vec<String>, String> {
    let resp = client
        .post(format!("{REKOR_BASE}/index/retrieve"))
        .json(&serde_json::json!({ "subject": subject }))
        .send()
        .map_err(|e| format!("Rekor subject search: {e}"))?
        .error_for_status()
        .map_err(|e| format!("Rekor subject search status: {e}"))?;
    let value: Value = resp
        .json()
        .map_err(|e| format!("parse Rekor subject search: {e}"))?;
    let Some(items) = value.as_array() else {
        return Err("Rekor subject search did not return an array".into());
    };
    Ok(items
        .iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect())
}

fn entry_digest_and_kind(body: &Value) -> (String, String) {
    let kind = body
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let digest = body
        .pointer("/spec/data/hash/value")
        .and_then(Value::as_str)
        .or_else(|| {
            body.pointer("/spec/payloadHash/value")
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .to_ascii_lowercase();
    (digest, kind)
}

fn monitor_identities(repo: &str, report_path: Option<&str>) -> Result<Vec<String>, String> {
    let client = Client::builder()
        .user_agent("tachyk-rekor-monitor/1.0")
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("build HTTP client: {e}"))?;
    let token = env::var("GH_TOKEN")
        .or_else(|_| env::var("GITHUB_TOKEN"))
        .ok()
        .filter(|s| !s.is_empty());

    let tags = list_names(
        &client,
        &format!("https://api.github.com/repos/{repo}/tags"),
        &token,
        "name",
    )?;
    let branches = list_names(
        &client,
        &format!("https://api.github.com/repos/{repo}/branches"),
        &token,
        "name",
    )?;
    let releases: Vec<Value> = github_get(
        &client,
        &format!("https://api.github.com/repos/{repo}/releases?per_page=100"),
        &token,
    )?
    .as_array()
    .cloned()
    .ok_or_else(|| "expected release array".to_string())?;

    let mut published = BTreeSet::new();
    let mut published_at: BTreeMap<String, i64> = BTreeMap::new();
    let mut published_digests: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for rel in &releases {
        if rel.get("draft").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let Some(tag) = rel.get("tag_name").and_then(Value::as_str) else {
            continue;
        };
        published.insert(tag.to_string());
        if let Some(ts) = rel.get("published_at").and_then(Value::as_str)
            && let Some(unix) = parse_rfc3339_unix(ts)
        {
            published_at.insert(tag.to_string(), unix);
        }
        let mut digests = BTreeSet::new();
        if let Some(assets) = rel.get("assets").and_then(Value::as_array) {
            for asset in assets {
                let Some(name) = asset.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if name.ends_with(".sigstore.json") {
                    continue;
                }
                let Some(url) = asset.get("browser_download_url").and_then(Value::as_str) else {
                    continue;
                };
                let bytes = client
                    .get(url)
                    .send()
                    .map_err(|e| format!("download {tag}/{name}: {e}"))?
                    .error_for_status()
                    .map_err(|e| format!("download status {tag}/{name}: {e}"))?
                    .bytes()
                    .map_err(|e| format!("read {tag}/{name}: {e}"))?;
                digests.insert(to_lower_hex(&Sha256::digest(&bytes)));
            }
        }
        published_digests.insert(tag.to_string(), digests);
    }

    let mut queries: Vec<(String, String)> = Vec::new();
    for tag in &tags {
        queries.push((
            format!("https://github.com/{repo}/.github/workflows/release.yml@refs/tags/{tag}"),
            format!("release-tag:{tag}"),
        ));
        queries.push((
            format!("https://github.com/{repo}/.github/workflows/container.yml@refs/tags/{tag}"),
            format!("container-tag:{tag}"),
        ));
    }
    for branch in &branches {
        queries.push((
            format!("https://github.com/{repo}/.github/workflows/release.yml@refs/heads/{branch}"),
            format!("release-branch:{branch}"),
        ));
        queries.push((
            format!(
                "https://github.com/{repo}/.github/workflows/container.yml@refs/heads/{branch}"
            ),
            format!("container-branch:{branch}"),
        ));
    }
    queries.push((
        format!(
            "https://github.com/{repo}/.github/workflows/sign-existing-releases.yml@refs/heads/main"
        ),
        "retroactive-main".into(),
    ));

    let mut findings = Vec::new();
    let mut anomalies = Vec::new();
    for (subject, label) in &queries {
        let entry_ids = subject_entry_ids(&client, subject)?;
        for entry_id in entry_ids {
            if entry_id.len() != 80 || !entry_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("Rekor subject search returned an invalid log entry id".into());
            }
            let entry_value =
                get_json_retry(&client, &format!("{REKOR_BASE}/log/entries/{entry_id}"))?;
            let entry_map: BTreeMap<String, Value> = serde_json::from_value(entry_value)
                .map_err(|e| format!("parse Rekor entry {entry_id}: {e}"))?;
            for entry in entry_map.values() {
                let Some(body_b64) = entry.get("body").and_then(Value::as_str) else {
                    anomalies.push(format!("{label}: entry {entry_id} has no body"));
                    continue;
                };
                let body_bytes = B64
                    .decode(body_b64)
                    .map_err(|e| format!("decode Rekor body: {e}"))?;
                let body: Value = serde_json::from_slice(&body_bytes)
                    .map_err(|e| format!("parse Rekor body: {e}"))?;
                let (digest, kind) = entry_digest_and_kind(&body);
                let mut status = "accepted".to_string();
                if let Some(pub_b64) = extract_rekor_public_key_b64(&body) {
                    let pem_bytes = B64
                        .decode(pub_b64)
                        .map_err(|e| format!("decode Rekor publicKey: {e}"))?;
                    let (uris, issuer) = extract_cert_san_and_issuer(&pem_bytes)?;
                    if issuer.as_deref() != Some(EXPECTED_ISSUER) {
                        status = "anomaly".into();
                        anomalies.push(format!(
                            "{label}: unexpected OIDC issuer {issuer:?} on {entry_id}"
                        ));
                    }
                    if !uris.iter().any(|u| u == subject) {
                        status = "anomaly".into();
                        anomalies.push(format!(
                            "{label}: certificate identity {uris:?} does not match queried subject"
                        ));
                    }
                }
                if let Some(tag) = label.strip_prefix("release-tag:") {
                    if !published.contains(tag) {
                        status = "anomaly".into();
                        anomalies.push(format!(
                            "release identity for unpublished tag {tag} has Rekor entry {entry_id}"
                        ));
                    } else if kind == "dsse" {
                        status = "attestation".into();
                    } else if !digest.is_empty()
                        && !published_digests
                            .get(tag)
                            .is_some_and(|set| set.contains(&digest))
                    {
                        let integrated = entry
                            .get("integratedTime")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        let published_time = published_at.get(tag).copied().unwrap_or(i64::MAX);
                        if integrated < published_time {
                            status = "superseded".into();
                        } else {
                            status = "anomaly".into();
                            anomalies.push(format!(
                                "{tag}: Rekor entry {entry_id} digest {digest} does not match a published release asset"
                            ));
                        }
                    }
                } else if let Some(tag) = label.strip_prefix("container-tag:") {
                    if !published.contains(tag) {
                        status = "anomaly".into();
                        anomalies.push(format!(
                            "container identity for unpublished tag {tag} has Rekor entry {entry_id}"
                        ));
                    }
                } else if let Some(branch) = label.strip_prefix("release-branch:") {
                    status = "anomaly".into();
                    anomalies.push(format!(
                        "release workflow identity on branch {branch} has Rekor entry {entry_id}"
                    ));
                } else if let Some(branch) = label.strip_prefix("container-branch:") {
                    if branch != "main" {
                        status = "anomaly".into();
                        anomalies.push(format!(
                            "container workflow identity on branch {branch} has Rekor entry {entry_id}"
                        ));
                    }
                } else if label == "retroactive-main" {
                    // Retroactive signatures of legacy releases are expected.
                }
                findings.push(IdentityFinding {
                    subject: subject.clone(),
                    entry_id: entry_id.clone(),
                    digest,
                    kind,
                    status,
                });
            }
        }
    }

    let accepted = findings.iter().filter(|f| f.status == "accepted").count();
    println!(
        "rekor-monitor: identity search checked {} Rekor entries across {} subjects; {accepted} accepted.",
        findings.len(),
        queries.len()
    );

    if let Some(path) = report_path {
        let mut json = String::from("{\n");
        json.push_str(&format!(
            "  \"repository\": {},\n",
            serde_json::to_string(repo).unwrap()
        ));
        json.push_str(&format!("  \"entries_checked\": {},\n", findings.len()));
        json.push_str(&format!("  \"anomalies\": {},\n", anomalies.len()));
        json.push_str("  \"findings\": [\n");
        for (i, f) in findings.iter().enumerate() {
            let comma = if i + 1 == findings.len() { "" } else { "," };
            json.push_str(&format!(
                "    {{\"subject\": {}, \"uuid\": {}, \"digest\": {}, \"kind\": {}, \"status\": {}}}{comma}\n",
                serde_json::to_string(&f.subject).unwrap(),
                serde_json::to_string(&f.entry_id).unwrap(),
                serde_json::to_string(&f.digest).unwrap(),
                serde_json::to_string(&f.kind).unwrap(),
                serde_json::to_string(&f.status).unwrap(),
            ));
        }
        json.push_str("  ]\n}\n");
        std::fs::write(path, json).map_err(|e| format!("write report {path}: {e}"))?;

        let md_path = format!("{path}.md");
        let mut md = String::from("# Rekor transparency monitor\n\n");
        md.push_str(&format!("Repository: {repo}\n\n"));
        md.push_str(&format!("Entries checked: {}\n\n", findings.len()));
        md.push_str(&format!("Anomalies: {}\n\n", anomalies.len()));
        if anomalies.is_empty() {
            md.push_str(
                "No unexpected Rekor entries were found for the tachyk signing identities.\n",
            );
        } else {
            md.push_str("Unexpected entries:\n\n");
            for a in &anomalies {
                md.push_str(&format!("- {a}\n"));
            }
        }
        std::fs::write(&md_path, md).map_err(|e| format!("write report {md_path}: {e}"))?;
        if let Ok(summary) = env::var("GITHUB_STEP_SUMMARY") {
            let text = std::fs::read_to_string(&md_path).unwrap_or_default();
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(summary)
                .and_then(|mut f| {
                    use std::io::Write;
                    f.write_all(text.as_bytes())
                });
        }
    }
    Ok(anomalies)
}
