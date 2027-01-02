//! Temporary three-node Hetzner Cloud cluster for nightly and release conformance runs.
//!
//! `cargo xtask conformance-lab sweep` removes stale `tachyk-conformance=nightly-*`
//! servers older than a configured threshold (default 6 hours) and orphaned nightly
//! SSH keys while enforcing protected-resource guards.
//! `cargo xtask conformance-lab provision` creates an SSH key and three servers,
//! `run` installs the freshly built tachyk binary, initializes TLS PKI, secrets
//! encryption, and RBAC, starts a control plane with two mTLS workers on the
//! VXLAN overlay, and runs `hydrophone --conformance`, `collect` downloads the
//! JUnit report, and `cleanup` deletes every server and SSH key carrying this
//! run's label.

use base64::Engine as _;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const API: &str = "https://api.hetzner.cloud/v1";
const LABEL_KEY: &str = "tachyk-conformance";
const NIGHTLY_LABEL_PREFIX: &str = "nightly-";
const DEFAULT_SWEEP_MAX_AGE_HOURS: u64 = 6;
const HYDROPHONE_VERSION: &str = "0.8.0";
const HYDROPHONE_ARCHIVE_SHA256: &str =
    "873f75a701d22f0f59c62fd0153101e7a37155984bf497ae035eab226949bdf4";
const KUBECTL_VERSION: &str = "v1.38.0";
const KUBECTL_SHA256: &str = "1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd";
const CONFORMANCE_IMAGE: &str = "registry.k8s.io/conformance:v1.38.0";
const NODES: [&str; 3] = ["cp1", "w1", "w2"];

/// Permanent and infrastructure server IDs that conformance automation must never delete.
const PROTECTED_SERVER_IDS: &[i64] = &[
    42307980,  // permanent non-tachyk host
    183209323, // tachyk-obs
    183893356, // tachyk-metrics
    183885362, // hetzner-4
    183885369, // hetzner-5
    183892402, // hetzner-6
    183892411, // hetzner-7
    183892414, // hetzner-8
];

/// Name prefixes of hosts managed outside nightly conformance automation.
const PROTECTED_NAME_PREFIXES: &[&str] = &["hetzner-", "tachyk-", "eph-", "v060-rc-"];

/// Permanent and infrastructure SSH key IDs that conformance automation must never delete.
const PROTECTED_SSH_KEY_IDS: &[i64] = &[
    10681403,  // personal key
    16366118,  // personal key
    134412143, // tachyk-obs-key
    134563451, // tachyk-metrics-key
    134579073, // tachyk-ephemeral-nologin
];

const USAGE: &str = "usage: cargo xtask conformance-lab <sweep|provision|run|collect|cleanup> [--state-dir <dir>] [--out-dir <dir>] [--binary <path>] [--server-type <type>] [--location <name>] [--max-age-hours <hours>]";

struct Lab {
    state_dir: PathBuf,
    out_dir: PathBuf,
    binary: PathBuf,
    server_type: String,
    location: String,
    run_id: String,
    max_age_hours: u64,
    token: String,
}

fn sanitize_id(raw: &str) -> String {
    let s: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if s.is_empty() { "local".into() } else { s }
}

fn can_delete_server(id: i64, name: &str, labels: &Map<String, Value>) -> Result<(), String> {
    if PROTECTED_SERVER_IDS.contains(&id) {
        return Err(format!(
            "refusing to delete protected server id {id} ({name})"
        ));
    }
    if PROTECTED_NAME_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Err(format!(
            "refusing to delete protected server name `{name}` (id {id})"
        ));
    }
    if labels.get("permanent").and_then(Value::as_str) == Some("true") {
        return Err(format!(
            "refusing to delete permanent server `{name}` (id {id})"
        ));
    }
    let has_label = labels
        .get(LABEL_KEY)
        .and_then(Value::as_str)
        .is_some_and(|v| !v.is_empty());
    if !has_label {
        return Err(format!(
            "refusing to delete server `{name}` (id {id}) without {LABEL_KEY} label"
        ));
    }
    Ok(())
}

fn can_delete_ssh_key(id: i64, name: &str, labels: &Map<String, Value>) -> Result<(), String> {
    if PROTECTED_SSH_KEY_IDS.contains(&id) {
        return Err(format!(
            "refusing to delete protected SSH key id {id} ({name})"
        ));
    }
    if PROTECTED_NAME_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Err(format!(
            "refusing to delete protected SSH key name `{name}` (id {id})"
        ));
    }
    let has_label = labels
        .get(LABEL_KEY)
        .and_then(Value::as_str)
        .is_some_and(|v| !v.is_empty());
    if !has_label {
        return Err(format!(
            "refusing to delete SSH key `{name}` (id {id}) without {LABEL_KEY} label"
        ));
    }
    Ok(())
}

/// Parses an RFC 3339 UTC timestamp such as `2026-12-31T14:52:50+00:00` or
/// `2026-12-31T14:52:50Z` into Unix epoch seconds.
fn parse_rfc3339_utc(ts: &str) -> Option<i64> {
    let bytes = ts.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = ts[0..4].parse().ok()?;
    let month: i64 = ts[5..7].parse().ok()?;
    let day: i64 = ts[8..10].parse().ok()?;
    let hour: i64 = ts[11..13].parse().ok()?;
    let min: i64 = ts[14..16].parse().ok()?;
    let sec: i64 = ts[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let mut rest = &ts[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        rest = &after_dot[digits..];
    }
    let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
    {
        let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
        let th: i64 = rest[1..3].parse().ok()?;
        let tm: i64 = rest[4..6].parse().ok()?;
        sign * (th * 3600 + tm * 60)
    } else {
        return None;
    };
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec - tz_offset_secs)
}

fn is_stale_nightly_server(
    server: &Value,
    now_epoch_secs: i64,
    max_age_secs: i64,
    current_run_id: &str,
) -> bool {
    let Some(id) = server.get("id").and_then(Value::as_i64) else {
        return false;
    };
    let name = server
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(labels) = server.get("labels").and_then(Value::as_object) else {
        return false;
    };
    if can_delete_server(id, name, labels).is_err() {
        return false;
    }
    let Some(label_val) = labels.get(LABEL_KEY).and_then(Value::as_str) else {
        return false;
    };
    if !label_val.starts_with(NIGHTLY_LABEL_PREFIX) || label_val == current_run_id {
        return false;
    }
    let Some(created) = server.get("created").and_then(Value::as_str) else {
        return false;
    };
    let Some(created_epoch) = parse_rfc3339_utc(created) else {
        return false;
    };
    now_epoch_secs.saturating_sub(created_epoch) >= max_age_secs
}

fn is_stale_nightly_ssh_key(
    key: &Value,
    active_labels: &HashSet<String>,
    current_run_id: &str,
) -> bool {
    let Some(id) = key.get("id").and_then(Value::as_i64) else {
        return false;
    };
    let name = key.get("name").and_then(Value::as_str).unwrap_or_default();
    let Some(labels) = key.get("labels").and_then(Value::as_object) else {
        return false;
    };
    if can_delete_ssh_key(id, name, labels).is_err() {
        return false;
    }
    let Some(label_val) = labels.get(LABEL_KEY).and_then(Value::as_str) else {
        return false;
    };
    if !label_val.starts_with(NIGHTLY_LABEL_PREFIX) || label_val == current_run_id {
        return false;
    }
    !active_labels.contains(label_val)
}

fn ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Writes an unencrypted OpenSSH ed25519 private key and its public key.
/// Persistent runners do not ship `ssh-keygen`, so the key is generated in-process.
fn write_openssh_ed25519(private_path: &Path, comment: &str) -> Result<(), String> {
    let pkcs8 =
        aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
            .map_err(|_| "ed25519 key generation failed".to_string())?;
    let der = pkcs8.as_ref();
    if der.len() < 32 {
        return Err("ed25519 PKCS#8 document is too short".into());
    }
    let seed = &der[der.len() - 32..];
    let pair = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| "ed25519 seed rejected".to_string())?;
    let public = aws_lc_rs::signature::KeyPair::public_key(&pair);
    let public_bytes = public.as_ref();
    if public_bytes.len() != 32 {
        return Err("unexpected ed25519 public key length".into());
    }

    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, public_bytes);

    let mut check = [0u8; 4];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut check)
        .map_err(|_| "random check bytes failed".to_string())?;

    let mut priv_section = Vec::new();
    priv_section.extend_from_slice(&check);
    priv_section.extend_from_slice(&check);
    ssh_string(&mut priv_section, b"ssh-ed25519");
    ssh_string(&mut priv_section, public_bytes);
    let mut secret = Vec::with_capacity(64);
    secret.extend_from_slice(seed);
    secret.extend_from_slice(public_bytes);
    ssh_string(&mut priv_section, &secret);
    ssh_string(&mut priv_section, comment.as_bytes());
    let mut pad = 1u8;
    while priv_section.len() % 8 != 0 {
        priv_section.push(pad);
        pad += 1;
    }

    let mut out = Vec::new();
    out.extend_from_slice(b"openssh-key-v1\0");
    ssh_string(&mut out, b"none");
    ssh_string(&mut out, b"none");
    ssh_string(&mut out, b"");
    out.extend_from_slice(&1u32.to_be_bytes());
    ssh_string(&mut out, &blob);
    ssh_string(&mut out, &priv_section);

    let pem_body = base64::engine::general_purpose::STANDARD.encode(&out);
    let mut pem = format!("-----{} OPENSSH PRIVATE KEY-----\n", "BEGIN");
    for chunk in pem_body.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str(&format!("-----{} OPENSSH PRIVATE KEY-----\n", "END"));

    write_private_file(private_path, pem.as_bytes())?;
    let pub_line = format!(
        "ssh-ed25519 {} {}\n",
        base64::engine::general_purpose::STANDARD.encode(&blob),
        comment
    );
    std::fs::write(private_path.with_extension("pub"), pub_line)
        .map_err(|e| format!("cannot write public key: {e}"))?;
    Ok(())
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.write_all(data)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn find_tool(name: &str) -> Result<PathBuf, String> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for extra in ["/usr/bin", "/bin", "/usr/local/bin"] {
        dirs.push(PathBuf::from(extra));
    }
    for dir in dirs {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "{name} was not found on PATH or in /usr/bin, /bin, /usr/local/bin"
    ))
}

fn run_cmd(cmd: &mut Command, what: &str) -> Result<String, String> {
    let out = cmd
        .output()
        .map_err(|e| format!("{what}: cannot start: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{what}: exit {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn utc_now() -> String {
    run_cmd(Command::new("date").args(["-u", "+%Y-%m-%d %H:%M"]), "date")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Lab {
    fn label_selector(&self) -> String {
        format!("{LABEL_KEY}={}", self.run_id)
    }

    fn key_path(&self) -> PathBuf {
        self.state_dir.join("id_ed25519")
    }

    /// Calls the Hetzner Cloud API with curl. The token is passed through a
    /// curl config on stdin so it never appears in the process list.
    fn api(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let url = format!("{API}{path}");
        let mut cmd = Command::new("curl");
        cmd.args([
            "-sS",
            "--fail-with-body",
            "-X",
            method,
            "-K",
            "-",
            "-H",
            "Content-Type: application/json",
        ])
        .arg(&url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let body_text = body.map(|b| b.to_string());
        if let Some(b) = &body_text {
            cmd.args(["--data", b]);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("curl {method} {path}: cannot start curl: {e}"))?;
        child
            .stdin
            .take()
            .ok_or("curl stdin unavailable")?
            .write_all(format!("header = \"Authorization: Bearer {}\"", self.token).as_bytes())
            .map_err(|e| format!("curl stdin: {e}"))?;
        let out = child
            .wait_with_output()
            .map_err(|e| format!("curl {method} {path}: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if !out.status.success() {
            return Err(format!(
                "Hetzner API {method} {path} failed: {} {}",
                String::from_utf8_lossy(&out.stderr).trim(),
                stdout.trim()
            ));
        }
        if stdout.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&stdout)
            .map_err(|e| format!("Hetzner API {method} {path}: invalid JSON: {e}"))
    }

    fn ssh_opts(&self) -> Vec<String> {
        vec![
            "-i".into(),
            self.key_path().display().to_string(),
            "-o".into(),
            "StrictHostKeyChecking=no".into(),
            "-o".into(),
            "UserKnownHostsFile=/dev/null".into(),
            "-o".into(),
            "ConnectTimeout=10".into(),
            "-o".into(),
            "ServerAliveInterval=30".into(),
            "-o".into(),
            "LogLevel=ERROR".into(),
        ]
    }

    fn ssh(&self, ip: &str, script: &str) -> Result<String, String> {
        let mut child = Command::new(find_tool("ssh")?)
            .args(self.ssh_opts())
            .arg(format!("root@{ip}"))
            .arg("bash -s")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("ssh: {e}"))?;
        child
            .stdin
            .take()
            .ok_or("ssh stdin unavailable")?
            .write_all(script.as_bytes())
            .map_err(|e| format!("ssh stdin: {e}"))?;
        let out = child.wait_with_output().map_err(|e| format!("ssh: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        print!("{stdout}");
        if !out.status.success() {
            return Err(format!(
                "remote command failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(stdout)
    }

    fn scp(&self, local: &Path, ip: &str, remote: &str) -> Result<(), String> {
        run_cmd(
            Command::new(find_tool("scp")?)
                .args(self.ssh_opts())
                .arg(local)
                .arg(format!("root@{ip}:{remote}")),
            &format!("scp {}", local.display()),
        )?;
        Ok(())
    }

    fn scp_from(&self, ip: &str, remote: &str, local: &Path) -> Result<(), String> {
        run_cmd(
            Command::new(find_tool("scp")?)
                .args(self.ssh_opts())
                .arg(format!("root@{ip}:{remote}"))
                .arg(local),
            &format!("scp {remote}"),
        )?;
        Ok(())
    }

    fn state_path(&self) -> PathBuf {
        self.state_dir.join("cluster.json")
    }

    fn load_state(&self) -> Result<Value, String> {
        let p = self.state_path();
        let text =
            std::fs::read_to_string(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("invalid {}: {e}", p.display()))
    }

    fn save_state(&self, state: &Value) -> Result<(), String> {
        std::fs::write(
            self.state_path(),
            serde_json::to_string_pretty(state).unwrap_or_default() + "\n",
        )
        .map_err(|e| format!("cannot write state: {e}"))
    }

    fn node_ips(&self) -> Result<Vec<(String, String)>, String> {
        let state = self.load_state()?;
        let nodes = state
            .get("nodes")
            .and_then(Value::as_array)
            .ok_or("state file has no nodes")?;
        let mut out = Vec::new();
        for n in nodes {
            let name = n.get("name").and_then(Value::as_str).unwrap_or_default();
            let ip = n.get("ip").and_then(Value::as_str).unwrap_or_default();
            if ip.is_empty() {
                return Err(format!("node {name} has no IP address"));
            }
            out.push((name.to_string(), ip.to_string()));
        }
        if out.len() != NODES.len() {
            return Err(format!(
                "expected {} nodes in state, found {}",
                NODES.len(),
                out.len()
            ));
        }
        Ok(out)
    }

    fn sweep(&self) -> Result<(), String> {
        let max_age_secs = (self.max_age_hours as i64).saturating_mul(3600);
        let now = now_epoch_secs();
        let res = self.api(
            "GET",
            &format!("/servers?label_selector={LABEL_KEY}&per_page=50"),
            None,
        )?;
        let servers = res
            .get("servers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut errors = Vec::new();
        let mut deleted_servers = 0usize;
        let mut active_labels: HashSet<String> = HashSet::new();

        for s in &servers {
            let id = s.get("id").and_then(Value::as_i64).unwrap_or_default();
            let name = s.get("name").and_then(Value::as_str).unwrap_or_default();
            let label_val = s
                .pointer(&format!("/labels/{LABEL_KEY}"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if is_stale_nightly_server(s, now, max_age_secs, &self.run_id) {
                println!("Sweeping stale nightly server {name} (id {id}, label {label_val})");
                if let Err(e) = self.api("DELETE", &format!("/servers/{id}"), None) {
                    errors.push(e);
                    if !label_val.is_empty() {
                        active_labels.insert(label_val);
                    }
                } else {
                    deleted_servers += 1;
                }
            } else if !label_val.is_empty() {
                active_labels.insert(label_val);
            }
        }

        if deleted_servers > 0 {
            std::thread::sleep(Duration::from_secs(5));
        }

        let key_res = self.api(
            "GET",
            &format!("/ssh_keys?label_selector={LABEL_KEY}&per_page=50"),
            None,
        )?;
        let keys = key_res
            .get("ssh_keys")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut deleted_keys = 0usize;
        for k in &keys {
            let id = k.get("id").and_then(Value::as_i64).unwrap_or_default();
            let name = k.get("name").and_then(Value::as_str).unwrap_or_default();
            if is_stale_nightly_ssh_key(k, &active_labels, &self.run_id) {
                println!("Sweeping orphaned nightly SSH key {name} (id {id})");
                if let Err(e) = self.api("DELETE", &format!("/ssh_keys/{id}"), None) {
                    errors.push(e);
                } else {
                    deleted_keys += 1;
                }
            }
        }

        println!(
            "Stale nightly sweep (>{}h) complete: deleted {} server(s), {} SSH key(s)",
            self.max_age_hours, deleted_servers, deleted_keys
        );
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn provision(&self) -> Result<(), String> {
        std::fs::create_dir_all(&self.state_dir).map_err(|e| format!("state dir: {e}"))?;
        let existing = self.list_servers()?;
        if !existing.is_empty() {
            return Err(format!(
                "{} server(s) already carry label {}; run cleanup first",
                existing.len(),
                self.label_selector()
            ));
        }
        println!("Creating SSH key for run {}", self.run_id);
        let key = self.key_path();
        let _ = std::fs::remove_file(&key);
        let _ = std::fs::remove_file(key.with_extension("pub"));
        write_openssh_ed25519(&key, "conformance-lab")?;
        let public_key = std::fs::read_to_string(key.with_extension("pub"))
            .map_err(|e| format!("cannot read public key: {e}"))?;
        let created = self.api(
            "POST",
            "/ssh_keys",
            Some(json!({
                "name": format!("conformance-{}", self.run_id),
                "public_key": public_key.trim(),
                "labels": { LABEL_KEY: self.run_id },
            })),
        )?;
        let key_id = created
            .pointer("/ssh_key/id")
            .and_then(Value::as_i64)
            .ok_or("SSH key creation returned no id")?;
        let mut state = json!({
            "runId": self.run_id,
            "sshKeyId": key_id,
            "serverType": self.server_type,
            "location": self.location,
            "nodes": [],
        });
        self.save_state(&state)?;

        println!(
            "Creating {} servers of type {} in {}",
            NODES.len(),
            self.server_type,
            self.location
        );
        for node in NODES {
            let name = format!("conformance-{}-{node}", self.run_id);
            let res = self.api(
                "POST",
                "/servers",
                Some(json!({
                    "name": name,
                    "server_type": self.server_type,
                    "image": "ubuntu-24.04",
                    "location": self.location,
                    "ssh_keys": [key_id],
                    "labels": { LABEL_KEY: self.run_id },
                    "public_net": { "enable_ipv4": true, "enable_ipv6": false },
                })),
            )?;
            let id = res.pointer("/server/id").and_then(Value::as_i64);
            let ip = res
                .pointer("/server/public_net/ipv4/ip")
                .and_then(Value::as_str)
                .map(str::to_string);
            let (Some(id), Some(ip)) = (id, ip) else {
                return Err(format!(
                    "server creation for {name} returned no id or IPv4 address"
                ));
            };
            println!("Created {name} (id {id})");
            state["nodes"]
                .as_array_mut()
                .ok_or("state nodes")?
                .push(json!({"name": node, "id": id, "ip": ip}));
            self.save_state(&state)?;
        }

        println!("Waiting for SSH on all nodes");
        for (_, ip) in self.node_ips()? {
            let deadline = Instant::now() + Duration::from_secs(300);
            while self.ssh(&ip, "true\n").is_err() {
                if Instant::now() > deadline {
                    return Err("SSH did not become ready within 5 minutes".into());
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        }
        println!("Provisioned {} nodes", NODES.len());
        Ok(())
    }

    fn download_tools(&self) -> Result<(PathBuf, PathBuf), String> {
        let tools = self.state_dir.join("tools");
        std::fs::create_dir_all(&tools).map_err(|e| format!("tools dir: {e}"))?;
        let verify = |path: &Path, want: &str| -> Result<(), String> {
            let got = run_cmd(Command::new("sha256sum").arg(path), "sha256sum")?;
            let got = got
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string();
            if got != want {
                return Err(format!(
                    "checksum mismatch for {}: got {got}, want {want}",
                    path.display()
                ));
            }
            Ok(())
        };
        let archive = tools.join("hydrophone.tar.gz");
        run_cmd(
            Command::new("curl")
                .args(["-sSfL", "-o"])
                .arg(&archive)
                .arg(format!(
                    "https://github.com/kubernetes-sigs/hydrophone/releases/download/v{HYDROPHONE_VERSION}/hydrophone_Linux_x86_64.tar.gz"
                )),
            "download hydrophone",
        )?;
        verify(&archive, HYDROPHONE_ARCHIVE_SHA256)?;
        run_cmd(
            Command::new("tar")
                .arg("-xzf")
                .arg(&archive)
                .arg("-C")
                .arg(&tools)
                .arg("hydrophone"),
            "extract hydrophone",
        )?;
        let kubectl = tools.join("kubectl");
        run_cmd(
            Command::new("curl")
                .args(["-sSfL", "-o"])
                .arg(&kubectl)
                .arg(format!(
                    "https://dl.k8s.io/release/{KUBECTL_VERSION}/bin/linux/amd64/kubectl"
                )),
            "download kubectl",
        )?;
        verify(&kubectl, KUBECTL_SHA256)?;
        Ok((tools.join("hydrophone"), kubectl))
    }

    fn run_suite(&self) -> Result<(), String> {
        if !self.binary.is_file() {
            return Err(format!("tachyk binary {} not found", self.binary.display()));
        }
        let nodes = self.node_ips()?;
        let cp_ip = nodes[0].1.clone();
        println!("Downloading hydrophone {HYDROPHONE_VERSION} and kubectl {KUBECTL_VERSION}");
        let (hydrophone, kubectl) = self.download_tools()?;

        println!("Uploading binaries");
        for (_, ip) in &nodes {
            self.scp(&self.binary, ip, "/usr/local/bin/tachyk")?;
        }
        self.scp(&kubectl, &cp_ip, "/usr/local/bin/kubectl")?;
        self.scp(&hydrophone, &cp_ip, "/usr/local/bin/hydrophone")?;

        println!("Installing runtime packages");
        let packages = "set -euo pipefail\nexport DEBIAN_FRONTEND=noninteractive\nchmod +x /usr/local/bin/tachyk /usr/local/bin/kubectl /usr/local/bin/hydrophone 2>/dev/null || true\napt-get update -qq\napt-get install -y -qq crun curl jq iproute2 iptables conntrack socat ca-certificates dnsutils >/dev/null\n";
        std::thread::scope(|scope| -> Result<(), String> {
            let jobs: Vec<_> = nodes
                .iter()
                .map(|(_, ip)| scope.spawn(move || self.ssh(ip, packages)))
                .collect();
            for j in jobs {
                j.join()
                    .map_err(|_| "package installation thread panicked")??;
            }
            Ok(())
        })?;

        println!("Starting the control plane with TLS, RBAC, and secrets encryption");
        self.ssh(
            &cp_ip,
            r#"set -euo pipefail
mkdir -p /var/lib/tachyk-data /var/lib/tachyk-pki /var/lib/tachyk-pods /var/log/tachyk /root/.kube /root/cncf-out
chmod 0700 /var/lib/tachyk-data /var/lib/tachyk-pki /root/.kube
/usr/local/bin/tachyk cert init --out /var/lib/tachyk-pki
/usr/local/bin/tachyk secrets keygen --out /var/lib/tachyk-data/secrets.kek
ADMIN_TOKEN="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
(umask 077 && printf '%s=admin\n' "$ADMIN_TOKEN" >/etc/tachyk-k8s-tokens )
chmod 0600 /etc/tachyk-k8s-tokens
nohup /usr/local/bin/tachyk \
  --data-dir /var/lib/tachyk-data \
  --tls-cert /var/lib/tachyk-pki/server.crt \
  --tls-key /var/lib/tachyk-pki/server.key \
  serve \
  --listen 0.0.0.0:7443 \
  --k8s-http 0.0.0.0:6443 \
  --tls-client-ca /var/lib/tachyk-pki/ca.crt \
  --rbac \
  --k8s-token-file /etc/tachyk-k8s-tokens \
  --secrets-encryption-key-file /var/lib/tachyk-data/secrets.kek \
  --scheduler >/var/log/tachyk/serve.log 2>&1 &
for i in $(seq 1 120); do
  curl --cacert /var/lib/tachyk-pki/ca.crt -sf https://127.0.0.1:6443/healthz >/dev/null 2>&1 && break
  sleep 0.5
done
curl --cacert /var/lib/tachyk-pki/ca.crt -sf https://127.0.0.1:6443/healthz >/dev/null
CA_B64="$(base64 -w0 /var/lib/tachyk-pki/ca.crt)"
previous_umask=$(umask)
umask 077
cat >/root/.kube/config <<KCFG
apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://127.0.0.1:6443
    certificate-authority-data: ${CA_B64}
  name: tachyk
contexts:
- context:
    cluster: tachyk
    user: admin
  name: tachyk
current-context: tachyk
users:
- name: admin
  user:
    token: ${ADMIN_TOKEN}
KCFG
chmod 0600 /root/.kube/config
# The agent and network process must create traversable root filesystems.
umask "$previous_umask"
unset ADMIN_TOKEN
NIC=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -n1)
nohup /usr/local/bin/tachyk \
  --tls-ca /var/lib/tachyk-pki/ca.crt \
  --tls-cert /var/lib/tachyk-pki/admin.crt \
  --tls-key /var/lib/tachyk-pki/admin.key \
  --tls-server-name localhost \
  agent --addr 127.0.0.1:7443 --node cp1 --work-dir /var/lib/tachyk-pods --overlay-mode vxlan --overlay-interface "$NIC" >/var/log/tachyk/agent.log 2>&1 &
nohup /usr/local/bin/tachyk \
  --tls-ca /var/lib/tachyk-pki/ca.crt \
  --tls-cert /var/lib/tachyk-pki/admin.crt \
  --tls-key /var/lib/tachyk-pki/admin.key \
  --tls-server-name localhost \
  net --addr 127.0.0.1:7443 >/var/log/tachyk/net.log 2>&1 &
"#,
        )?;

        println!("Distributing mTLS client credentials to workers");
        let pki_dir = self.state_dir.join("pki");
        std::fs::create_dir_all(&pki_dir).map_err(|e| format!("pki dir: {e}"))?;
        for f in ["ca.crt", "admin.crt", "admin.key"] {
            self.scp_from(
                &cp_ip,
                &format!("/var/lib/tachyk-pki/{f}"),
                &pki_dir.join(f),
            )?;
        }

        println!("Starting the workers");
        for (name, ip) in nodes.iter().skip(1) {
            self.ssh(
                ip,
                "set -euo pipefail\nmkdir -p /var/lib/tachyk-pki /var/lib/tachyk-pods /var/log/tachyk\nchmod 0700 /var/lib/tachyk-pki\n",
            )?;
            for f in ["ca.crt", "admin.crt", "admin.key"] {
                self.scp(&pki_dir.join(f), ip, &format!("/var/lib/tachyk-pki/{f}"))?;
            }
            let script = format!(
                r#"set -euo pipefail
chmod 0600 /var/lib/tachyk-pki/admin.key
NIC=$(ip route get 1.1.1.1 | awk '{{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}}' | head -n1)
nohup /usr/local/bin/tachyk \
  --tls-ca /var/lib/tachyk-pki/ca.crt \
  --tls-cert /var/lib/tachyk-pki/admin.crt \
  --tls-key /var/lib/tachyk-pki/admin.key \
  --tls-server-name localhost \
  agent --addr {cp_ip}:7443 --node {name} --work-dir /var/lib/tachyk-pods --overlay-mode vxlan --overlay-interface "$NIC" >/var/log/tachyk/agent.log 2>&1 &
nohup /usr/local/bin/tachyk \
  --tls-ca /var/lib/tachyk-pki/ca.crt \
  --tls-cert /var/lib/tachyk-pki/admin.crt \
  --tls-key /var/lib/tachyk-pki/admin.key \
  --tls-server-name localhost \
  net --addr {cp_ip}:7443 >/var/log/tachyk/net.log 2>&1 &
"#
            );
            self.ssh(ip, &script)?;
        }

        println!("Waiting for three Ready nodes");
        self.ssh(
            &cp_ip,
            r#"set -euo pipefail
cnt=0
for i in $(seq 1 180); do
  cnt=$(kubectl get nodes --no-headers 2>/dev/null | awk '$2=="Ready"{c++} END{print c+0}')
  [ "$cnt" = "3" ] && break
  sleep 2
done
kubectl get nodes -o wide
[ "$cnt" = "3" ]
"#,
        )?;

        println!("Preflight: DNS and service account pod");
        let preflight = r#"set -euo pipefail
kubectl delete pod preflight-dns --ignore-not-found --wait=true --timeout=30s >/dev/null 2>&1 || true
cat <<'PREFLIGHT' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: preflight-dns
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: preflight-dns
    image: registry.k8s.io/e2e-test-images/busybox:1.36.1-1
    command: ["sh", "-c", "nslookup kubernetes.default.svc.cluster.local && test -f /var/run/secrets/kubernetes.io/serviceaccount/token && echo PREFLIGHT_OK"]
    securityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      runAsUser: 65534
      capabilities:
        drop: ["ALL"]
      seccompProfile:
        type: RuntimeDefault
PREFLIGHT
ph=""
for i in $(seq 1 90); do
  ph=$(kubectl get pod preflight-dns -o jsonpath="{.status.phase}" 2>/dev/null || true)
  { [ "$ph" = "Succeeded" ] || [ "$ph" = "Failed" ]; } && break
  sleep 2
done
kubectl logs preflight-dns 2>&1 || true
if [ "$ph" != "Succeeded" ]; then
  kubectl get pod preflight-dns -o jsonpath='{.status.containerStatuses[*].state}{"\n"}' 2>&1 || true
  echo
fi
kubectl delete pod preflight-dns --wait=true --timeout=30s >/dev/null 2>&1 || true
[ "$ph" = "Succeeded" ]
"#;

        // The preflight pod is diagnostic. Product failures, including ones that
        // affect this pod, must still reach the official suite so its results and
        // failing specs are recorded.
        let mut last_preflight_error = None;
        for attempt in 1..=2 {
            if attempt > 1 {
                std::thread::sleep(std::time::Duration::from_secs(15));
                println!("Retrying preflight after allowing the cluster to settle");
            }
            match self.ssh(&cp_ip, preflight) {
                Ok(_) => {
                    last_preflight_error = None;
                    break;
                }
                Err(e) => {
                    println!("Preflight attempt {attempt} failed: {e}");
                    last_preflight_error = Some(e);
                }
            }
        }
        if last_preflight_error.is_some() {
            println!(
                "Warning: DNS preflight did not succeed; continuing with hydrophone to record the full conformance results"
            );
        }

        println!("Running hydrophone --conformance");
        let started = utc_now();
        let result = self.ssh(
            &cp_ip,
            &format!(
                "set -uo pipefail\nrm -rf /root/cncf-out/*\nhydrophone --kubeconfig /root/.kube/config --conformance --conformance-image {CONFORMANCE_IMAGE} --output-dir /root/cncf-out --startup-timeout 10m --progress-status-interval 60s > /root/cncf-out/hydrophone.log 2>&1\nrc=$?\ntail -n 40 /root/cncf-out/hydrophone.log\necho HYDROPHONE_EXIT=$rc\ntest -f /root/cncf-out/junit_01.xml\n"
            ),
        );
        let finished = utc_now();
        let mut state = self.load_state()?;
        state["startedAtUtc"] = json!(started);
        state["finishedAtUtc"] = json!(finished);
        self.save_state(&state)?;
        // A failing suite still writes junit_01.xml; the report records the failures.
        result.map(|_| ())
    }

    fn collect(&self) -> Result<(), String> {
        let nodes = self.node_ips()?;
        let cp_ip = &nodes[0].1;
        std::fs::create_dir_all(&self.out_dir).map_err(|e| format!("out dir: {e}"))?;
        self.scp_from(
            cp_ip,
            "/root/cncf-out/junit_01.xml",
            &self.out_dir.join("junit_01.xml"),
        )?;
        let _ = self.scp_from(
            cp_ip,
            "/root/cncf-out/e2e.log",
            &self.out_dir.join("e2e.log"),
        );
        let _ = self.scp_from(
            cp_ip,
            "/root/cncf-out/hydrophone.log",
            &self.out_dir.join("hydrophone.log"),
        );
        let state = self.load_state().unwrap_or(Value::Null);
        let meta = json!({
            "startedAtUtc": state.get("startedAtUtc").cloned().unwrap_or(Value::Null),
            "finishedAtUtc": state.get("finishedAtUtc").cloned().unwrap_or(Value::Null),
            "serverType": state.get("serverType").cloned().unwrap_or(Value::Null),
            "location": state.get("location").cloned().unwrap_or(Value::Null),
        });
        std::fs::write(
            self.out_dir.join("run-metadata.json"),
            serde_json::to_string_pretty(&meta).unwrap_or_default() + "\n",
        )
        .map_err(|e| format!("cannot write run-metadata.json: {e}"))?;
        println!("Collected results into {}", self.out_dir.display());
        Ok(())
    }

    fn list_servers(&self) -> Result<Vec<Value>, String> {
        let res = self.api(
            "GET",
            &format!(
                "/servers?label_selector={}&per_page=50",
                self.label_selector()
            ),
            None,
        )?;
        Ok(res
            .get("servers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    fn list_keys(&self) -> Result<Vec<Value>, String> {
        let res = self.api(
            "GET",
            &format!(
                "/ssh_keys?label_selector={}&per_page=50",
                self.label_selector()
            ),
            None,
        )?;
        Ok(res
            .get("ssh_keys")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    fn cleanup(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        for s in self.list_servers()? {
            let id = s.get("id").and_then(Value::as_i64).unwrap_or_default();
            let name = s.get("name").and_then(Value::as_str).unwrap_or_default();
            let empty_labels = Map::new();
            let labels = s
                .get("labels")
                .and_then(Value::as_object)
                .unwrap_or(&empty_labels);
            if let Err(reason) = can_delete_server(id, name, labels) {
                errors.push(reason);
                continue;
            }
            println!("Deleting server {name} (id {id})");
            if let Err(e) = self.api("DELETE", &format!("/servers/{id}"), None) {
                errors.push(e);
            }
        }
        std::thread::sleep(Duration::from_secs(5));
        for k in self.list_keys()? {
            let id = k.get("id").and_then(Value::as_i64).unwrap_or_default();
            let name = k.get("name").and_then(Value::as_str).unwrap_or_default();
            let empty_labels = Map::new();
            let labels = k
                .get("labels")
                .and_then(Value::as_object)
                .unwrap_or(&empty_labels);
            if let Err(reason) = can_delete_ssh_key(id, name, labels) {
                errors.push(reason);
                continue;
            }
            println!("Deleting SSH key {name} (id {id})");
            if let Err(e) = self.api("DELETE", &format!("/ssh_keys/{id}"), None) {
                errors.push(e);
            }
        }
        let servers = self.list_servers()?;
        let keys = self.list_keys()?;
        if !servers.is_empty() || !keys.is_empty() {
            errors.push(format!(
                "leftover resources with label {}: {} server(s), {} SSH key(s)",
                self.label_selector(),
                servers.len(),
                keys.len()
            ));
        }
        if errors.is_empty() {
            println!(
                "Cleanup complete: no resources with label {} remain",
                self.label_selector()
            );
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

pub fn run(root: &Path, args: &[String]) -> bool {
    let Some(action) = args.first().map(String::as_str) else {
        eprintln!("{USAGE}");
        return false;
    };
    let mut state_dir = None;
    let mut out_dir = None;
    let mut binary = None;
    let mut server_type = "cpx32".to_string();
    let mut location = "fsn1".to_string();
    let mut max_age_hours = DEFAULT_SWEEP_MAX_AGE_HOURS;
    let mut i = 1;
    while i < args.len() {
        let value = args.get(i + 1).cloned();
        match (args[i].as_str(), value) {
            ("--state-dir", Some(v)) => state_dir = Some(v),
            ("--out-dir", Some(v)) => out_dir = Some(v),
            ("--binary", Some(v)) => binary = Some(v),
            ("--server-type", Some(v)) => server_type = v,
            ("--location", Some(v)) => location = v,
            ("--max-age-hours", Some(v)) => match v.parse::<u64>() {
                Ok(h) if h > 0 => max_age_hours = h,
                _ => {
                    eprintln!("conformance-lab: invalid --max-age-hours `{v}`");
                    return false;
                }
            },
            (other, _) => {
                eprintln!("conformance-lab: unknown option or missing value for `{other}`");
                eprintln!("{USAGE}");
                return false;
            }
        }
        i += 2;
    }
    let abs = |p: String| {
        if Path::new(&p).is_absolute() {
            PathBuf::from(p)
        } else {
            root.join(p)
        }
    };
    let run_id = sanitize_id(
        &std::env::var("CONFORMANCE_RUN_ID")
            .or_else(|_| std::env::var("GITHUB_RUN_ID"))
            .unwrap_or_else(|_| "local".into()),
    );
    let token = std::env::var("HCLOUD_TOKEN").unwrap_or_default();
    if token.trim().is_empty() {
        eprintln!("conformance-lab: HCLOUD_TOKEN is not set");
        return false;
    }
    let lab = Lab {
        state_dir: state_dir
            .map(abs)
            .unwrap_or_else(|| root.join("target/conformance-lab")),
        out_dir: out_dir
            .map(abs)
            .unwrap_or_else(|| root.join("target/conformance-results")),
        binary: binary
            .map(abs)
            .unwrap_or_else(|| root.join("target/release/tachyk")),
        server_type,
        location,
        run_id,
        max_age_hours,
        token,
    };
    let result = match action {
        "sweep" => lab.sweep(),
        "provision" => lab.provision(),
        "run" => lab.run_suite(),
        "collect" => lab.collect(),
        "cleanup" => lab.cleanup(),
        other => {
            eprintln!("conformance-lab: unknown action `{other}`");
            eprintln!("{USAGE}");
            return false;
        }
    };
    match result {
        Ok(()) => true,
        Err(e) => {
            eprintln!("conformance-lab {action}: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels_map(entries: &[(&str, &str)]) -> Map<String, Value> {
        let mut m = Map::new();
        for (k, v) in entries {
            m.insert((*k).to_string(), Value::String((*v).to_string()));
        }
        m
    }

    #[test]
    fn generated_openssh_key_is_accepted_by_ssh_keygen_when_present() {
        let dir = std::env::temp_dir().join(format!("conformance-keygen-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let key = dir.join("id_ed25519");
        write_openssh_ed25519(&key, "conformance-lab").expect("generate key");
        let pub_text = std::fs::read_to_string(key.with_extension("pub")).expect("pub");
        assert!(pub_text.starts_with("ssh-ed25519 "));
        if let Ok(tool) = find_tool("ssh-keygen") {
            let derived = run_cmd(
                Command::new(tool).args(["-y", "-f"]).arg(&key),
                "ssh-keygen -y",
            )
            .expect("ssh-keygen accepts generated private key");
            let derived_blob = derived.split_whitespace().nth(1).unwrap_or_default();
            let written_blob = pub_text.split_whitespace().nth(1).unwrap_or_default();
            assert_eq!(derived_blob, written_blob);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_ids_are_label_safe() {
        assert_eq!(sanitize_id("nightly-12345"), "nightly-12345");
        assert_eq!(sanitize_id("a b/c"), "abc");
        assert_eq!(sanitize_id(""), "local");
    }

    #[test]
    fn server_deletion_guard_allows_labeled_conformance_servers() {
        let labels = labels_map(&[(LABEL_KEY, "nightly-12345")]);
        assert!(can_delete_server(999999, "conformance-nightly-12345-cp1", &labels).is_ok());
    }

    #[test]
    fn server_deletion_guard_blocks_protected_ids_and_prefixes() {
        let labels = labels_map(&[(LABEL_KEY, "nightly-12345")]);
        for &id in PROTECTED_SERVER_IDS {
            assert!(
                can_delete_server(id, "conformance-nightly-12345-cp1", &labels).is_err(),
                "must block protected server id {id}"
            );
        }
        for name in [
            "hetzner-4",
            "tachyk-obs",
            "tachyk-metrics",
            "eph-12345-1",
            "v060-rc-cp1",
        ] {
            assert!(
                can_delete_server(999999, name, &labels).is_err(),
                "must block protected prefix {name}"
            );
        }
        let permanent = labels_map(&[(LABEL_KEY, "nightly-12345"), ("permanent", "true")]);
        assert!(can_delete_server(999999, "conformance-nightly-12345-cp1", &permanent).is_err());
        let unlabeled = Map::new();
        assert!(can_delete_server(999999, "conformance-nightly-12345-cp1", &unlabeled).is_err());
    }

    #[test]
    fn ssh_key_deletion_guard_blocks_protected_keys() {
        let labels = labels_map(&[(LABEL_KEY, "nightly-12345")]);
        assert!(can_delete_ssh_key(999999, "conformance-nightly-12345", &labels).is_ok());
        for &id in PROTECTED_SSH_KEY_IDS {
            assert!(
                can_delete_ssh_key(id, "conformance-nightly-12345", &labels).is_err(),
                "must block protected ssh key id {id}"
            );
        }
        assert!(can_delete_ssh_key(999999, "tachyk-obs-key", &labels).is_err());
        assert!(can_delete_ssh_key(999999, "conformance-nightly-12345", &Map::new()).is_err());
    }

    #[test]
    fn rfc3339_utc_parsing_and_stale_nightly_filter() {
        let t0 = parse_rfc3339_utc("2026-12-31T10:00:00+00:00").expect("valid +00:00");
        let t1 = parse_rfc3339_utc("2026-12-31T16:00:00Z").expect("valid Z");
        assert_eq!(t1 - t0, 6 * 3600);

        let stale = json!({
            "id": 999901,
            "name": "conformance-nightly-100-cp1",
            "created": "2026-12-31T09:59:59+00:00",
            "labels": { LABEL_KEY: "nightly-100" },
        });
        assert!(is_stale_nightly_server(&stale, t1, 6 * 3600, "nightly-200"));
        assert!(!is_stale_nightly_server(
            &stale,
            t1,
            6 * 3600,
            "nightly-100"
        ));

        let fresh = json!({
            "id": 999902,
            "name": "conformance-nightly-101-cp1",
            "created": "2026-12-31T12:00:00+00:00",
            "labels": { LABEL_KEY: "nightly-101" },
        });
        assert!(!is_stale_nightly_server(
            &fresh,
            t1,
            6 * 3600,
            "nightly-200"
        ));

        let manual_rc = json!({
            "id": 999903,
            "name": "v060-rc-cp1",
            "created": "2026-12-30T00:00:00+00:00",
            "labels": { LABEL_KEY: "v060-rc-20261231" },
        });
        assert!(!is_stale_nightly_server(
            &manual_rc,
            t1,
            6 * 3600,
            "nightly-200"
        ));

        let active = HashSet::from(["nightly-101".to_string()]);
        let orphan_key = json!({
            "id": 888801,
            "name": "conformance-nightly-100",
            "labels": { LABEL_KEY: "nightly-100" },
        });
        let active_key = json!({
            "id": 888802,
            "name": "conformance-nightly-101",
            "labels": { LABEL_KEY: "nightly-101" },
        });
        assert!(is_stale_nightly_ssh_key(
            &orphan_key,
            &active,
            "nightly-200"
        ));
        assert!(!is_stale_nightly_ssh_key(
            &active_key,
            &active,
            "nightly-200"
        ));
    }
}
