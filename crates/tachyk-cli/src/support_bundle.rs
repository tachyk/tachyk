//! `tachyk support-bundle`: anonymized, deterministic diagnostic archive generation.

use crate::doctor_cli::{
    DoctorOptions, collect_certificates, http_get, normalize_api_url, run_checks,
};
use crate::redact::{RedactionOptions, is_private_key_file, redact_json_to_string, redact_text};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Options for `tachyk support-bundle`.
#[derive(Debug, Clone)]
pub struct SupportBundleOptions {
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub api: Option<String>,
    pub since: Option<String>,
    pub no_redact: bool,
    pub mask_ips: bool,
    pub tls_ca: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

/// Maximum size of a single collected log file (4 MiB).
const MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Serialize)]
struct ManifestFile {
    path: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct Manifest {
    schema_version: u32,
    tachyk_version: String,
    redaction: &'static str,
    ipv4_masking: bool,
    since: Option<String>,
    files: Vec<ManifestFile>,
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Parses durations such as `30s`, `15m`, `2h`, `7d`, or plain seconds.
pub fn parse_duration_secs(spec: &str) -> Result<u64, String> {
    let s = spec.trim();
    if s.is_empty() {
        return Err("empty duration".to_string());
    }
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        _ => (s, 1),
    };
    let value: u64 = num.parse().map_err(|_| {
        format!("invalid --since duration '{spec}' (expected e.g. 30s, 15m, 2h, 7d)")
    })?;
    value
        .checked_mul(mult)
        .ok_or_else(|| format!("--since duration '{spec}' is too large"))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn host_info() -> serde_json::Value {
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem = |key: &str| -> Option<u64> {
        meminfo.lines().find_map(|l| {
            let rest = l.strip_prefix(key)?.strip_prefix(':')?;
            rest.split_whitespace().next()?.parse::<u64>().ok()
        })
    };
    let hostname = read_trim("/proc/sys/kernel/hostname").unwrap_or_default();
    serde_json::json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "hostname": hostname,
        "proc_version": read_trim("/proc/version"),
        "kernel_release": read_trim("/proc/sys/kernel/osrelease"),
        "cgroup_controllers": read_trim("/sys/fs/cgroup/cgroup.controllers"),
        "lsm": read_trim("/sys/kernel/security/lsm"),
        "ip_forward": read_trim("/proc/sys/net/ipv4/ip_forward"),
        "memory_total_kib": mem("MemTotal"),
        "memory_available_kib": mem("MemAvailable"),
        "cpu_count": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
    })
}

fn cluster_info(data_dir: Option<&Path>) -> serde_json::Value {
    let mut features = BTreeMap::new();
    if let Some(dir) = data_dir {
        features.insert("pki_present", dir.join("pki").is_dir());
        features.insert(
            "raft_state_present",
            dir.join("raft_log.wal").is_file() || dir.join("raft_hard_state.bin").is_file(),
        );
        features.insert("wal_present", dir.join(tachyk_wal::WAL_FILENAME).is_file());
        features.insert(
            "snapshot_present",
            dir.join(tachyk_wal::SNAPSHOT_FILENAME).is_file(),
        );
    }
    serde_json::json!({
        "tachyk_version": env!("CARGO_PKG_VERSION"),
        "fips_build": cfg!(feature = "fips"),
        "data_dir_features": features,
    })
}

fn raft_snapshot(root: &Path) -> serde_json::Value {
    let mut files = Vec::new();
    for name in [
        "raft_log.wal",
        "raft_hard_state.bin",
        "raft_meta.bin",
        "raft_peers.bin",
        tachyk_wal::WAL_FILENAME,
        tachyk_wal::SNAPSHOT_FILENAME,
    ] {
        let path = crate::doctor_cli::storage_dir(root).join(name);
        if let Ok(meta) = fs::metadata(&path) {
            let mut entry = serde_json::json!({
                "file": name,
                "size_bytes": meta.len(),
            });
            if name == "raft_log.wal"
                && let Ok(data) = fs::read(&path)
            {
                let (entries, tail, corrupt) = crate::doctor_cli::verify_raft_log(&data);
                entry["entries"] = serde_json::json!(entries);
                entry["trailing_bytes"] = serde_json::json!(tail);
                entry["crc_mismatch"] = serde_json::json!(corrupt);
            }
            files.push(entry);
        }
    }
    serde_json::json!({ "files": files })
}

fn is_log_candidate(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if is_private_key_file(&lower) || lower == tachyk_wal::WAL_FILENAME || lower.ends_with(".wal") {
        return false;
    }
    lower.ends_with(".log") || lower.ends_with(".jsonl") || lower.ends_with(".out")
}

fn collect_logs(data_dir: &Path, since_secs: Option<u64>) -> Vec<(String, String)> {
    let cutoff = since_secs.map(|s| now_unix().saturating_sub(s));
    let mut out = Vec::new();
    let mut stack = vec![data_dir.to_path_buf()];
    let mut paths = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if path.file_name().is_some_and(|n| n == "pki") {
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() && is_log_candidate(&entry.file_name().to_string_lossy()) {
                paths.push(path);
            }
        }
    }
    paths.sort();
    for path in paths {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_LOG_BYTES {
            continue;
        }
        if let Some(cutoff) = cutoff {
            let modified = meta
                .modified()
                .ok()
                .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if modified < cutoff {
                continue;
            }
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let rel = path
            .strip_prefix(data_dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        out.push((format!("logs/{rel}"), text));
    }
    out
}

/// Collects sanitized copies of Kubernetes Secret-like JSON/YAML files in the data dir
/// only for diagnostics? No: secrets are never copied. This helper lists excluded files.
fn list_excluded_secret_files(data_dir: &Path) -> Vec<String> {
    let mut excluded = Vec::new();
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, root, out);
            } else if is_private_key_file(&entry.file_name().to_string_lossy()) {
                out.push(
                    path.strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    walk(data_dir, data_dir, &mut excluded);
    excluded.sort();
    excluded
}

fn add_json(
    files: &mut BTreeMap<String, Vec<u8>>,
    name: &str,
    value: &serde_json::Value,
    redact: RedactionOptions,
) {
    let mut text = redact_json_to_string(value, redact);
    text.push('\n');
    files.insert(name.to_string(), text.into_bytes());
}

/// Builds the deterministic tar.gz bytes of a support bundle.
async fn build_bundle(opts: &SupportBundleOptions) -> Result<(Vec<u8>, Manifest), String> {
    let redact = RedactionOptions {
        no_redact: opts.no_redact,
        mask_ips: opts.mask_ips,
    };
    let since_secs = match &opts.since {
        Some(s) => Some(parse_duration_secs(s)?),
        None => None,
    };
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    let doctor_opts = DoctorOptions {
        format: "json".to_string(),
        data_dir: opts.data_dir.clone(),
        addr: None,
        api: opts.api.clone(),
        strict: false,
        tls_ca: opts.tls_ca.clone(),
        tls_cert: opts.tls_cert.clone(),
        tls_key: opts.tls_key.clone(),
        tls_server_name: None,
    };
    let report = run_checks(&doctor_opts).await;
    let report_value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    add_json(&mut files, "doctor.json", &report_value, redact);
    add_json(&mut files, "host.json", &host_info(), redact);
    add_json(
        &mut files,
        "cluster.json",
        &cluster_info(opts.data_dir.as_deref()),
        redact,
    );

    if let Some(dir) = &opts.data_dir {
        if !dir.is_dir() {
            return Err(format!("data directory {} does not exist", dir.display()));
        }
        let (certs, errors) = collect_certificates(dir);
        add_json(
            &mut files,
            "certificates.json",
            &serde_json::json!({ "certificates": certs, "errors": errors }),
            redact,
        );
        add_json(&mut files, "storage.json", &raft_snapshot(dir), redact);
        for (name, text) in collect_logs(dir, since_secs) {
            let mut clean = redact_text(&text, redact);
            if !clean.ends_with('\n') {
                clean.push('\n');
            }
            files.insert(name, clean.into_bytes());
        }
        let excluded = list_excluded_secret_files(dir);
        add_json(
            &mut files,
            "excluded-files.json",
            &serde_json::json!({
                "reason": "private key files are never included in support bundles",
                "excluded": excluded,
            }),
            redact,
        );
    }

    if let Some(api) = &opts.api {
        let base = normalize_api_url(api);
        let client = crate::doctor_cli::build_http_client(&doctor_opts)?;
        let endpoints = [
            ("api/version.json", "/version"),
            ("api/nodes.json", "/api/v1/nodes"),
            ("api/pods.json", "/api/v1/pods"),
            ("api/services.json", "/api/v1/services"),
            ("api/events.json", "/api/v1/events"),
            ("api/secrets-redacted.json", "/api/v1/secrets"),
            ("api/wg-mesh-peers.json", "/tachyk/v1/wg-mesh/peers"),
        ];
        for (name, path) in endpoints {
            match http_get(&client, &format!("{base}{path}")).await {
                Ok((status, body)) => {
                    let value = match serde_json::from_str::<serde_json::Value>(&body) {
                        Ok(v) => serde_json::json!({ "status": status, "body": v }),
                        Err(_) => serde_json::json!({ "status": status, "body": body }),
                    };
                    add_json(&mut files, name, &value, redact);
                }
                Err(e) => add_json(&mut files, name, &serde_json::json!({ "error": e }), redact),
            }
        }
        match http_get(&client, &format!("{base}/metrics")).await {
            Ok((status, body)) => {
                let mut text = format!("# HTTP {status}\n");
                text.push_str(&redact_text(&body, redact));
                files.insert("api/metrics.txt".to_string(), text.into_bytes());
            }
            Err(e) => {
                files.insert(
                    "api/metrics.txt".to_string(),
                    format!("# error: {e}\n").into_bytes(),
                );
            }
        }
    }

    // Final safety sweep: private keys must never appear, even with --no-redact.
    for data in files.values_mut() {
        if let Ok(text) = std::str::from_utf8(data) {
            let stripped = crate::redact::strip_private_keys(text);
            if stripped != text {
                *data = stripped.into_bytes();
            }
        }
    }
    files.retain(|name, _| !name.rsplit('/').next().is_some_and(is_private_key_file));

    let manifest = Manifest {
        schema_version: 1,
        tachyk_version: env!("CARGO_PKG_VERSION").to_string(),
        redaction: if opts.no_redact {
            "disabled by --no-redact (private keys still removed)"
        } else {
            "enabled"
        },
        ipv4_masking: opts.mask_ips,
        since: opts.since.clone(),
        files: files
            .iter()
            .map(|(path, data)| ManifestFile {
                path: path.clone(),
                size_bytes: data.len() as u64,
                sha256: sha256_hex(data),
            })
            .collect(),
    };
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    manifest_bytes.push(b'\n');

    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = tar::Builder::new(encoder);
    let mut all: Vec<(&String, &Vec<u8>)> = files.iter().collect();
    let manifest_name = "manifest.json".to_string();
    all.push((&manifest_name, &manifest_bytes));
    all.sort_by(|a, b| a.0.cmp(b.0));
    for (name, data) in all {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(tar::EntryType::Regular);
        header
            .set_username("root")
            .map_err(|e| format!("tar header: {e}"))?;
        header
            .set_groupname("root")
            .map_err(|e| format!("tar header: {e}"))?;
        header.set_cksum();
        builder
            .append_data(&mut header, name, data.as_slice())
            .map_err(|e| format!("tar append {name}: {e}"))?;
    }
    let encoder = builder
        .into_inner()
        .map_err(|e| format!("tar finish: {e}"))?;
    let bytes = encoder.finish().map_err(|e| format!("gzip finish: {e}"))?;
    Ok((bytes, manifest))
}

/// Entry point for `tachyk support-bundle`.
pub async fn run_support_bundle(
    opts: SupportBundleOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    let output = opts
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from("tachyk-support-bundle.tar.gz"));
    let (bytes, manifest) = build_bundle(&opts).await?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = output.with_extension("tar.gz.tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, &output)?;
    println!(
        "support bundle written to {} ({} files, {} bytes, sha256={}, redaction={})",
        output.display(),
        manifest.files.len() + 1,
        bytes.len(),
        sha256_hex(&bytes),
        manifest.redaction
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_since_durations() {
        assert_eq!(parse_duration_secs("30s"), Ok(30));
        assert_eq!(parse_duration_secs("15m"), Ok(900));
        assert_eq!(parse_duration_secs("2h"), Ok(7200));
        assert_eq!(parse_duration_secs("7d"), Ok(604_800));
        assert_eq!(parse_duration_secs("45"), Ok(45));
        assert!(parse_duration_secs("soon").is_err());
    }

    #[test]
    fn log_candidates_exclude_keys_and_wal() {
        assert!(is_log_candidate("audit.log"));
        assert!(!is_log_candidate("wal.log"));
        assert!(!is_log_candidate("server.key"));
    }
}
