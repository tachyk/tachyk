use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use subtle::ConstantTimeEq;
use worker::*;

type HmacSha256 = Hmac<Sha256>;

const RUNNER_VERSION: &str = "2.339.1";
const RUNNER_SHA256_X64: &str = "54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f";
const RUNNER_SHA256_ARM64: &str =
    "e281e58381a03c67a5f4387b0323ac57c879e24872a46e14570b1ef0690f49d0";
const EPHEMERAL_LABEL: &str = "tachyk-ephemeral";
const EPHEMERAL_LIGHT_LABEL: &str = "tachyk-ephemeral-light";
const EPHEMERAL_ROLE: &str = "tachyk-ephemeral-runner";

#[derive(Debug, Deserialize)]
struct WebhookPayload {
    action: Option<String>,
    repository: Option<RepoInfo>,
    workflow_job: Option<WorkflowJob>,
}

#[derive(Debug, Deserialize)]
struct RepoInfo {
    name: String,
    full_name: String,
}

#[derive(Debug, Deserialize)]
struct WorkflowJob {
    id: u64,
    #[serde(default)]
    run_id: u64,
    #[serde(default)]
    labels: Vec<String>,
    runner_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JitConfigResponse {
    encoded_jit_config: String,
}

#[derive(Debug, Deserialize)]
struct HcloudServersResponse {
    servers: Vec<HcloudServer>,
}

#[derive(Debug, Deserialize, Default)]
struct HcloudServerType {
    #[serde(default)]
    cores: u32,
    #[serde(default)]
    cpu_type: String,
}

#[derive(Debug, Deserialize)]
struct HcloudServer {
    id: u64,
    name: String,
    status: String,
    created: String,
    #[serde(default)]
    labels: HashMap<String, String>,
    #[serde(default)]
    server_type: HcloudServerType,
}

/// Project shared-core ceiling confirmed on 2026-12-31. Previously 120.
const SHARED_CORE_LIMIT: u32 = 240;
const EPHEMERAL_X64_CORES: u32 = 4;
const EPHEMERAL_LIGHT_X64_CORES: u32 = 2;

#[derive(Debug, Deserialize)]
struct WorkflowRunsResponse {
    #[serde(default)]
    workflow_runs: Vec<WorkflowRunItem>,
}

#[derive(Debug, Deserialize)]
struct WorkflowRunItem {
    id: u64,
    #[serde(default)]
    created_at: String,
}

#[derive(Debug, Deserialize)]
struct WorkflowJobsResponse {
    #[serde(default)]
    jobs: Vec<WorkflowJobDetail>,
}

#[derive(Debug, Deserialize)]
struct WorkflowJobDetail {
    id: u64,
    status: String,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    started_at: String,
}

#[derive(Debug, Serialize)]
struct HealthResponse<'a> {
    status: &'a str,
    service: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arch {
    X64,
    Arm64,
}

struct Config {
    github_org: String,
    runner_group_id: u64,
    hetzner_firewall_id: u64,
    hetzner_ssh_key_id: u64,
    max_concurrent_vms: usize,
    max_vm_lifetime_secs: u64,
    watched_repos: Vec<String>,
    github_token: String,
    github_app_id: Option<String>,
    github_app_installation_id: Option<String>,
    github_app_private_key: Option<String>,
    hcloud_token: String,
    webhook_secret: String,
}

impl Config {
    fn from_env(env: &Env) -> Result<Self> {
        let github_org = env.var("GITHUB_ORG")?.to_string();
        let runner_group_id: u64 = env
            .var("RUNNER_GROUP_ID")?
            .to_string()
            .parse()
            .map_err(|_| Error::RustError("invalid RUNNER_GROUP_ID".into()))?;
        let hetzner_firewall_id: u64 = env
            .var("HETZNER_FIREWALL_ID")?
            .to_string()
            .parse()
            .map_err(|_| Error::RustError("invalid HETZNER_FIREWALL_ID".into()))?;
        let hetzner_ssh_key_id =
            parse_nologin_ssh_key(&env.var("HETZNER_NOLOGIN_SSH_KEY_ID")?.to_string())
                .map_err(Error::RustError)?;
        let max_concurrent_vms: usize = env
            .var("MAX_CONCURRENT_VMS")?
            .to_string()
            .parse()
            .map_err(|_| Error::RustError("invalid MAX_CONCURRENT_VMS".into()))?;
        let max_vm_lifetime_secs: u64 = env
            .var("MAX_VM_LIFETIME_SECS")?
            .to_string()
            .parse()
            .map_err(|_| Error::RustError("invalid MAX_VM_LIFETIME_SECS".into()))?;
        let watched_repos: Vec<String> = env
            .var("WATCHED_REPOS")?
            .to_string()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let github_app_id = optional_secret(env, "GITHUB_APP_ID");
        let github_app_installation_id = optional_secret(env, "GITHUB_APP_INSTALLATION_ID");
        let github_app_private_key = optional_secret(env, "GITHUB_APP_PRIVATE_KEY");
        let github_token = if github_app_id.is_some()
            && github_app_installation_id.is_some()
            && github_app_private_key.is_some()
        {
            String::new()
        } else {
            env.secret("GITHUB_TOKEN")?.to_string()
        };
        let hcloud_token = env.secret("HCLOUD_TOKEN")?.to_string();
        let webhook_secret = env.secret("WEBHOOK_SECRET")?.to_string();
        Ok(Self {
            github_org,
            runner_group_id,
            hetzner_firewall_id,
            hetzner_ssh_key_id,
            max_concurrent_vms,
            max_vm_lifetime_secs,
            watched_repos,
            github_token,
            github_app_id,
            github_app_installation_id,
            github_app_private_key,
            hcloud_token,
            webhook_secret,
        })
    }
}

fn b64url(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Builds a GitHub App JWT (RS256) valid for nine minutes.
fn github_app_jwt(app_id: &str, private_key_pem: &str, now_secs: u64) -> Result<String> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::sha2::Sha256;
    use rsa::signature::{SignatureEncoding, Signer};
    use rsa::{pkcs1v15::SigningKey, PrivateKey};

    let pem = private_key_pem.replace("\\n", "\n");
    let key = PrivateKey::from_pkcs8_pem(&pem)
        .or_else(|_| PrivateKey::from_pkcs1_pem(&pem))
        .map_err(|_| Error::RustError("invalid GitHub App private key".into()))?;
    let header = b64url(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = serde_json::json!({
        "iat": now_secs.saturating_sub(60),
        "exp": now_secs + 540,
        "iss": app_id,
    });
    let payload = b64url(claims.to_string().as_bytes());
    let signing_input = format!("{header}.{payload}");
    let signer = SigningKey::<Sha256>::new(key);
    let signature = signer.sign(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", b64url(&signature.to_vec())))
}

#[derive(Debug, Deserialize)]
struct InstallationTokenResponse {
    token: String,
}

/// Exchanges a GitHub App JWT for a short-lived installation access token.
async fn mint_installation_token(
    app_id: &str,
    installation_id: &str,
    private_key_pem: &str,
) -> Result<String> {
    let now_secs = (Date::now().as_millis() / 1000) as u64;
    let jwt = github_app_jwt(app_id, private_key_pem, now_secs)?;
    let url = format!("https://api.github.com/app/installations/{installation_id}/access_tokens");
    let (status, text) = http_json(
        Method::Post,
        &url,
        &jwt,
        "tachyk-runner-controller/0.1",
        Some("{}".to_string()),
    )
    .await?;
    if status != 201 {
        return Err(Error::RustError(format!(
            "github installation token request failed: status={status}"
        )));
    }
    let parsed: InstallationTokenResponse =
        serde_json::from_str(&text).map_err(|e| Error::RustError(e.to_string()))?;
    Ok(parsed.token)
}

fn optional_secret(env: &Env, name: &str) -> Option<String> {
    env.secret(name)
        .ok()
        .map(|v| v.to_string())
        .filter(|v| !v.trim().is_empty())
}

impl Config {
    /// Uses a short-lived GitHub App installation token when the App secrets
    /// are configured; otherwise falls back to the personal access token.
    async fn resolve_github_token(&mut self) -> Result<()> {
        if let (Some(app_id), Some(installation_id), Some(key)) = (
            self.github_app_id.as_deref(),
            self.github_app_installation_id.as_deref(),
            self.github_app_private_key.as_deref(),
        ) {
            self.github_token = mint_installation_token(app_id, installation_id, key).await?;
        }
        if self.github_token.is_empty() {
            return Err(Error::RustError("no GitHub credential configured".into()));
        }
        Ok(())
    }
}

fn verify_github_signature(secret: &str, body: &[u8], header_value: &str) -> bool {
    let Some(sig_hex) = header_value.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    if provided.len() != expected.len() {
        return false;
    }
    bool::from(provided.as_slice().ct_eq(expected.as_slice()))
}

fn has_ephemeral_label(labels: &[String]) -> bool {
    labels.iter().any(|l| {
        l.eq_ignore_ascii_case(EPHEMERAL_LABEL) || l.eq_ignore_ascii_case(EPHEMERAL_LIGHT_LABEL)
    })
}

fn is_light_job(labels: &[String]) -> bool {
    labels
        .iter()
        .any(|l| l.eq_ignore_ascii_case(EPHEMERAL_LIGHT_LABEL))
}

/// Light and standard runners register disjoint labels. A light runner can
/// never receive a heavy job, and every VM still executes a single job.
fn runner_labels(arch: Arch, light: bool) -> Vec<&'static str> {
    match (arch, light) {
        (Arch::X64, true) => vec![
            "self-hosted",
            "Linux",
            "X64",
            "hetzner",
            EPHEMERAL_LIGHT_LABEL,
        ],
        (Arch::X64, false) => vec!["self-hosted", "Linux", "X64", "hetzner", EPHEMERAL_LABEL],
        (Arch::Arm64, _) => vec!["self-hosted", "Linux", "ARM64", "hetzner", EPHEMERAL_LABEL],
    }
}

/// Cheapest server types first, followed by available equivalents with the
/// same architecture, core count, and shared CPU type.
fn server_types_for(arch: Arch, light: bool) -> &'static [&'static str] {
    match (arch, light) {
        (Arch::X64, true) => &["cx23", "cpx22"],
        (Arch::X64, false) => &["cx33", "cpx32"],
        (Arch::Arm64, _) => &["cax21"],
    }
}

fn is_resource_unavailable(status: u16, body: &str) -> bool {
    matches!(status, 400 | 409 | 412 | 503)
        && serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v.pointer("/error/code")
                    .and_then(|c| c.as_str())
                    .map(str::to_owned)
            })
            .is_some_and(|code| code == "resource_unavailable")
}

fn detect_arch(labels: &[String]) -> Arch {
    if labels
        .iter()
        .any(|l| l.eq_ignore_ascii_case("arm64") || l.eq_ignore_ascii_case("aarch64"))
    {
        Arch::Arm64
    } else {
        Arch::X64
    }
}

fn sanitize_label_value(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    while out.ends_with('-') || out.ends_with('_') || out.ends_with('.') {
        out.pop();
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

fn build_ephemeral_cloud_init(arch: Arch, jit_config: &str) -> String {
    let (tar_arch, sha256) = match arch {
        Arch::X64 => ("x64", RUNNER_SHA256_X64),
        Arch::Arm64 => ("arm64", RUNNER_SHA256_ARM64),
    };
    format!(
        r#"#cloud-config
disable_root: true
ssh_pwauth: false
package_update: true
packages:
  - ca-certificates
  - curl
  - gnupg
  - git
  - jq
  - build-essential
  - pkg-config
  - libssl-dev
  - clang
  - lld
  - cmake
  - python3
  - python3-pip
  - python3-venv
  - unzip
  - xz-utils
  - zstd
  - tar
  - gzip
  - file
  - gettext-base
  - shellcheck
  - nodejs
  - npm

write_files:
  - path: /etc/ssh/sshd_config.d/00-tachyk-hardening.conf
    permissions: '0644'
    content: |
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      PermitRootLogin no
  - path: /etc/sysctl.d/99-tachyk-runner-hardening.conf
    permissions: '0644'
    content: |
      kernel.kptr_restrict = 2
      kernel.dmesg_restrict = 1
      kernel.yama.ptrace_scope = 1
      kernel.unprivileged_bpf_disabled = 1
      net.ipv4.conf.all.rp_filter = 1
      net.ipv4.conf.default.rp_filter = 1
      net.ipv4.tcp_syncookies = 1
      net.ipv4.conf.all.accept_redirects = 0
      net.ipv6.conf.all.accept_redirects = 0
      net.ipv4.conf.all.send_redirects = 0
  - path: /usr/local/bin/run-ephemeral.sh
    permissions: '0755'
    content: |
      #!/usr/bin/env bash
      set -uo pipefail
      trap 'poweroff -f' EXIT
      JIT_FILE="/run/tachyk-jitconfig"
      JIT_VAL="$(cat "$JIT_FILE")"
      rm -f "$JIT_FILE"
      timeout 6600 su - runner -c "umask 022 && cd /home/runner/actions-runner && ./run.sh --jitconfig '$JIT_VAL'" || true

runcmd:
  - systemctl disable --now ssh.service ssh.socket || true
  - passwd --lock root
  - sysctl --system
  - useradd -m -s /bin/bash runner
  - chmod 0750 /home/runner
  - mkdir -p /home/runner/actions-runner
  - chown runner:runner /home/runner/actions-runner
  - su - runner -c 'cd /home/runner/actions-runner && curl -fsSL --retry 5 -o runner.tar.gz "https://github.com/actions/runner/releases/download/v{ver}/actions-runner-linux-{tar_arch}-{ver}.tar.gz" && echo "{sha256}  runner.tar.gz" | sha256sum -c - && tar xzf runner.tar.gz && rm -f runner.tar.gz'
  - /home/runner/actions-runner/bin/installdependencies.sh || true
  - install -m 0600 -o root -g root /dev/null /run/tachyk-jitconfig
  - printf '%s' '{jit_config}' > /run/tachyk-jitconfig
  - nohup /usr/local/bin/run-ephemeral.sh >/var/log/tachyk-ephemeral.log 2>&1 &
"#,
        ver = RUNNER_VERSION,
        tar_arch = tar_arch,
        sha256 = sha256,
        jit_config = jit_config
    )
}

async fn http_json(
    method: Method,
    url: &str,
    bearer_token: &str,
    user_agent: &str,
    body: Option<String>,
) -> Result<(u16, String)> {
    let headers = Headers::new();
    headers.set("Authorization", &format!("Bearer {}", bearer_token))?;
    headers.set("Accept", "application/json")?;
    headers.set("User-Agent", user_agent)?;
    let mut init = RequestInit::new();
    init.with_method(method);
    if let Some(b) = body {
        headers.set("Content-Type", "application/json")?;
        init.with_body(Some(b.into()));
    }
    init.with_headers(headers);
    let req = Request::new_with_init(url, &init)?;
    let mut resp = Fetch::Request(req).send().await?;
    let status = resp.status_code();
    let text = resp.text().await?;
    Ok((status, text))
}

fn github_backoff_ms(attempt: u32, retry_after_secs: Option<u64>) -> u64 {
    if let Some(secs) = retry_after_secs {
        return secs.saturating_mul(1000).min(30_000);
    }
    500u64.saturating_mul(1u64 << attempt.min(4)).min(8_000)
}

fn is_github_rate_limited(status: u16) -> bool {
    status == 429 || status == 403
}

/// GET a GitHub API URL with ETag conditional requests and backoff on
/// secondary rate limits (403/429). A 304 response reuses the cached body.
async fn github_get(url: &str, bearer_token: &str) -> Result<(u16, String)> {
    let cache = Cache::default();
    let mut cached_etag: Option<String> = None;
    let mut cached_body: Option<String> = None;
    if let Ok(Some(mut hit)) = cache.get(url, false).await {
        cached_etag = hit.headers().get("ETag").ok().flatten();
        cached_body = hit.text().await.ok();
    }

    let mut attempt = 0u32;
    loop {
        let headers = Headers::new();
        headers.set("Authorization", &format!("Bearer {}", bearer_token))?;
        headers.set("Accept", "application/vnd.github+json")?;
        headers.set("User-Agent", "tachyk-runner-controller/0.1")?;
        headers.set("X-GitHub-Api-Version", "2022-11-28")?;
        if let Some(etag) = cached_etag.as_deref() {
            headers.set("If-None-Match", etag)?;
        }
        let mut init = RequestInit::new();
        init.with_method(Method::Get);
        init.with_headers(headers);
        let req = Request::new_with_init(url, &init)?;
        let mut resp = Fetch::Request(req).send().await?;
        let status = resp.status_code();
        if status == 304 {
            if let Some(body) = cached_body.clone() {
                return Ok((200, body));
            }
        }
        if is_github_rate_limited(status) && attempt < 3 {
            let retry_after = resp
                .headers()
                .get("Retry-After")
                .ok()
                .flatten()
                .and_then(|v| v.parse::<u64>().ok());
            let wait = github_backoff_ms(attempt, retry_after);
            console_error!("github rate limited status={} retry_in_ms={}", status, wait);
            Delay::from(std::time::Duration::from_millis(wait)).await;
            attempt += 1;
            continue;
        }
        let etag = resp.headers().get("ETag").ok().flatten();
        let text = resp.text().await?;
        if status == 200 {
            if let Some(etag) = etag {
                if let Ok(mut stored) = Response::ok(text.clone()) {
                    let _ = stored.headers_mut().set("ETag", &etag);
                    let _ = stored.headers_mut().set("Cache-Control", "max-age=120");
                    let _ = cache.put(url, stored).await;
                }
            }
        }
        return Ok((status, text));
    }
}

async fn list_ephemeral_servers(cfg: &Config) -> Result<Vec<HcloudServer>> {
    let url = format!(
        "https://api.hetzner.cloud/v1/servers?label_selector=role%3D{}&per_page=50",
        EPHEMERAL_ROLE
    );
    let (status, text) = http_json(
        Method::Get,
        &url,
        &cfg.hcloud_token,
        "tachyk-runner-controller/0.1",
        None,
    )
    .await?;
    if status != 200 {
        return Err(Error::RustError(format!(
            "hetzner list servers failed: status={}",
            status
        )));
    }
    let parsed: HcloudServersResponse =
        serde_json::from_str(&text).map_err(|e| Error::RustError(e.to_string()))?;
    Ok(parsed.servers)
}

async fn list_all_servers(cfg: &Config) -> Result<Vec<HcloudServer>> {
    let mut all = Vec::new();
    for page in 1..=10 {
        let url = format!(
            "https://api.hetzner.cloud/v1/servers?per_page=50&page={}",
            page
        );
        let (status, text) = http_json(
            Method::Get,
            &url,
            &cfg.hcloud_token,
            "tachyk-runner-controller/0.1",
            None,
        )
        .await?;
        if status != 200 {
            return Err(Error::RustError(format!(
                "hetzner list servers failed: status={}",
                status
            )));
        }
        let parsed: HcloudServersResponse =
            serde_json::from_str(&text).map_err(|e| Error::RustError(e.to_string()))?;
        let count = parsed.servers.len();
        all.extend(parsed.servers);
        if count < 50 {
            break;
        }
    }
    Ok(all)
}

fn shared_cores_in_use(servers: &[HcloudServer]) -> u32 {
    servers
        .iter()
        .filter(|s| s.server_type.cpu_type == "shared")
        .map(|s| s.server_type.cores)
        .sum()
}

fn shared_core_budget_allows(servers: &[HcloudServer], needed_cores: u32) -> bool {
    shared_cores_in_use(servers).saturating_add(needed_cores) <= SHARED_CORE_LIMIT
}

fn fresh_ephemeral_count(servers: &[HcloudServer]) -> usize {
    servers
        .iter()
        .filter(|s| s.labels.get("role").map(String::as_str) == Some(EPHEMERAL_ROLE))
        .count()
}

/// A newly queued job waits for the oldest-first reconciler when another
/// older workflow run is already queued.
fn has_older_queued_run(runs: &[WorkflowRunItem], current_run_id: u64) -> bool {
    runs.iter()
        .any(|run| run.id != current_run_id && (current_run_id == 0 || run.id < current_run_id))
}

fn is_hetzner_limit_error(status: u16, body: &str) -> bool {
    status == 403
        && (body.contains("resource_limit_exceeded")
            || body.contains("limit exceeded")
            || body.contains("server_shared_cores_limit"))
}

/// Hetzner server IDs the controller must never delete: protected project
/// servers and the dedicated persistent runner servers.
const PROTECTED_SERVER_IDS: &[u64] = &[
    42_307_980,  // cloud.eu.fastnetworks.biz
    183_209_323, // tachyk-obs
    183_885_362, // hetzner-4
    183_885_369, // hetzner-5
    183_892_402, // hetzner-6
    183_892_411, // hetzner-7
    183_892_414, // hetzner-8
    183_893_356, // tachyk-metrics (permanent)
];

/// Hetzner firewall IDs the controller must never delete, modify, or attach.
const PROTECTED_FIREWALL_IDS: &[u64] = &[
    12_541_428, // tachyk-runners-fw
    12_541_856, // tachyk-metrics-fw (permanent)
];
const PROTECTED_SERVER_NAMES: &[&str] = &["tachyk-metrics"];
const CONTROLLER_MANAGER: &str = "tachyk-runner-controller";
const EPHEMERAL_NAME_PREFIX: &str = "eph-";

/// Returns true only for servers this controller created: label
/// managed_by=tachyk-runner-controller, label role=tachyk-ephemeral-runner,
/// name prefix eph-, and an ID and name outside the protected set.
fn may_delete_server(server: &HcloudServer) -> bool {
    if PROTECTED_SERVER_IDS.contains(&server.id) {
        return false;
    }
    if PROTECTED_SERVER_NAMES.contains(&server.name.as_str()) {
        return false;
    }
    if server.labels.get("permanent").map(String::as_str) == Some("true") {
        return false;
    }
    if server.labels.get("role").map(String::as_str) == Some("tachyk-metrics") {
        return false;
    }
    if server.name.starts_with("hetzner-")
        || server.name.starts_with("tachyk-")
        || server.name.starts_with("gb")
    {
        return false;
    }
    if !server.name.starts_with(EPHEMERAL_NAME_PREFIX) {
        return false;
    }
    if server.labels.get("managed_by").map(String::as_str) != Some(CONTROLLER_MANAGER) {
        return false;
    }
    if server.labels.get("role").map(String::as_str) != Some(EPHEMERAL_ROLE) {
        return false;
    }
    true
}

/// Protected firewalls are never deleted or modified by this controller.
#[cfg_attr(not(test), allow(dead_code))]
fn may_modify_firewall(firewall_id: u64) -> bool {
    !PROTECTED_FIREWALL_IDS.contains(&firewall_id)
}

/// The runner firewall may be attached to a newly created ephemeral VM.
/// The metrics firewall must never be attached, deleted, or modified.
fn may_attach_firewall(firewall_id: u64) -> bool {
    firewall_id != 12_541_856
}

async fn delete_hcloud_server(cfg: &Config, server: &HcloudServer) -> Result<()> {
    if !may_delete_server(server) {
        console_error!(
            "refusing to delete server {} ({}): not a controller-managed ephemeral runner",
            server.name,
            server.id
        );
        return Ok(());
    }
    let server_id = server.id;
    let url = format!("https://api.hetzner.cloud/v1/servers/{}", server_id);
    let (status, _text) = http_json(
        Method::Delete,
        &url,
        &cfg.hcloud_token,
        "tachyk-runner-controller/0.1",
        None,
    )
    .await?;
    if status >= 400 && status != 404 {
        return Err(Error::RustError(format!(
            "hetzner delete server {} failed: status={}",
            server_id, status
        )));
    }
    Ok(())
}

async fn generate_jit_config(
    cfg: &Config,
    runner_name: &str,
    arch: Arch,
    light: bool,
) -> Result<String> {
    let url = format!(
        "https://api.github.com/orgs/{}/actions/runners/generate-jitconfig",
        cfg.github_org
    );
    let labels = runner_labels(arch, light);
    let payload = serde_json::json!({
        "name": runner_name,
        "runner_group_id": cfg.runner_group_id,
        "labels": labels,
        "work_folder": "_work"
    });
    let (status, text) = http_json(
        Method::Post,
        &url,
        &cfg.github_token,
        "tachyk-runner-controller/0.1",
        Some(payload.to_string()),
    )
    .await?;
    if status != 201 {
        return Err(Error::RustError(format!(
            "github generate-jitconfig failed: status={}",
            status
        )));
    }
    let parsed: JitConfigResponse =
        serde_json::from_str(&text).map_err(|e| Error::RustError(e.to_string()))?;
    Ok(parsed.encoded_jit_config)
}

async fn spawn_ephemeral_vm(
    cfg: &Config,
    repo_name: &str,
    job_id: u64,
    labels: &[String],
    existing_servers: &[HcloudServer],
    covered_job_ids: Option<&HashSet<String>>,
) -> Result<&'static str> {
    let job_id_str = job_id.to_string();
    let already_covered = match covered_job_ids {
        Some(covered) => covered.contains(&job_id_str),
        None => existing_servers
            .iter()
            .any(|s| s.labels.get("gh_job_id").map(String::as_str) == Some(job_id_str.as_str())),
    };
    if already_covered {
        return Ok("already-exists");
    }
    if existing_servers.len() >= cfg.max_concurrent_vms {
        return Ok("at-capacity");
    }
    let arch = detect_arch(labels);
    let light = is_light_job(labels);
    if light && arch == Arch::Arm64 {
        return Err(Error::RustError(
            "tachyk-ephemeral-light supports only X64 jobs".into(),
        ));
    }
    let needed_cores = if light {
        EPHEMERAL_LIGHT_X64_CORES
    } else {
        EPHEMERAL_X64_CORES
    };
    // Callers pass only ephemeral servers. Shared-core usage includes the
    // persistent runners and every other server in the project.
    let project_servers = list_all_servers(cfg).await?;
    if fresh_ephemeral_count(&project_servers) >= cfg.max_concurrent_vms {
        return Ok("at-capacity");
    }
    if !shared_core_budget_allows(&project_servers, needed_cores) {
        console_log!(
            "shared core budget exhausted: used={} limit={}; leaving job {} queued",
            shared_cores_in_use(&project_servers),
            SHARED_CORE_LIMIT,
            job_id
        );
        if shared_core_budget_allows(&project_servers, EPHEMERAL_LIGHT_X64_CORES) {
            return Ok("light-only");
        }
        return Ok("at-capacity");
    }

    // tachyk-runners-fw is the inbound-closed firewall attached to new ephemeral
    // VMs. Attaching it does not change firewall rules. Never attach the metrics
    // firewall, and never delete or modify either protected firewall.
    if cfg.hetzner_firewall_id == 12_541_856 || !may_attach_firewall(cfg.hetzner_firewall_id) {
        return Err(Error::RustError(
            "refusing to attach a protected firewall".into(),
        ));
    }
    let suffix = Date::now().as_millis() % 10000;
    let runner_name = format!("eph-{}-{}", job_id, suffix);
    let jit_config = generate_jit_config(cfg, &runner_name, arch, light).await?;
    let user_data = build_ephemeral_cloud_init(arch, &jit_config);

    let server_types = server_types_for(arch, light);
    let server_type = server_types[0];
    let location = if job_id % 2 == 0 { "fsn1" } else { "nbg1" };
    let mut payload = build_server_payload(
        &runner_name,
        server_type,
        location,
        cfg,
        &job_id_str,
        repo_name,
        &user_data,
    );

    let mut attempt = 0;
    let (status, text) = loop {
        payload["server_type"] = serde_json::json!(server_types[attempt]);
        let (status, text) = http_json(
            Method::Post,
            "https://api.hetzner.cloud/v1/servers",
            &cfg.hcloud_token,
            "tachyk-runner-controller/0.1",
            Some(payload.to_string()),
        )
        .await?;
        // Retry only an explicit refusal to allocate the requested server type.
        // A refused request creates no server, so the unused JIT configuration
        // can be used for the equivalent type without starting a second VM.
        if is_resource_unavailable(status, &text) && attempt + 1 < server_types.len() {
            console_log!(
                "server type {} unavailable for job {}; trying {}",
                server_types[attempt],
                job_id,
                server_types[attempt + 1]
            );
            attempt += 1;
            continue;
        }
        break (status, text);
    };
    if status != 201 {
        if is_hetzner_limit_error(status, &text) {
            console_error!(
                "hetzner resource limit reached while creating job {}; leaving queued jobs queued",
                job_id
            );
            return Ok("limit-exceeded");
        }
        return Err(Error::RustError(format!(
            "hetzner create server failed for job {}: status={} body={}",
            job_id,
            status,
            text.chars().take(300).collect::<String>()
        )));
    }
    // Log only whether a password was returned, never the response contents.
    if root_password_is_null(&text) {
        console_log!(
            "created {} with ssh_key={} root_password=null",
            runner_name,
            cfg.hetzner_ssh_key_id
        );
    } else {
        console_error!(
            "created {} but the create response did not confirm root_password=null; ssh_key={}",
            runner_name,
            cfg.hetzner_ssh_key_id
        );
    }
    Ok("spawned")
}

/// Only a dedicated no-login key may be attached to ephemeral VMs. Fail closed
/// if the key is missing or refers to an existing personal or host key.
fn parse_nologin_ssh_key(value: &str) -> std::result::Result<u64, String> {
    let id: u64 = value
        .parse()
        .map_err(|_| "invalid HETZNER_NOLOGIN_SSH_KEY_ID".to_string())?;
    if id == 0 || [10_681_403, 16_366_118, 134_412_143, 134_563_451].contains(&id) {
        return Err("HETZNER_NOLOGIN_SSH_KEY_ID must be the dedicated no-login key".into());
    }
    Ok(id)
}

fn build_server_payload(
    runner_name: &str,
    server_type: &str,
    location: &str,
    cfg: &Config,
    job_id_str: &str,
    repo_name: &str,
    user_data: &str,
) -> serde_json::Value {
    serde_json::json!({
        "name": runner_name,
        "server_type": server_type,
        "image": "ubuntu-24.04",
        "location": location,
        // Supplying a public key whose private key was discarded prevents
        // Hetzner from generating and emailing a root password.
        "ssh_keys": [cfg.hetzner_ssh_key_id],
        "firewalls": [{ "firewall": cfg.hetzner_firewall_id }],
        "public_net": {
            "enable_ipv4": true,
            "enable_ipv6": false
        },
        "labels": {
            "role": EPHEMERAL_ROLE,
            "gh_job_id": job_id_str,
            "gh_repo": sanitize_label_value(repo_name),
            "managed_by": "tachyk-runner-controller",
            "ssh_key": cfg.hetzner_ssh_key_id.to_string()
        },
        "user_data": user_data
    })
}

fn root_password_is_null(response: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(response)
        .ok()
        .is_some_and(|v| v.get("root_password").is_some_and(|p| p.is_null()))
}

async fn delete_vm_for_completed_job(cfg: &Config, runner_name: Option<&str>) -> Result<usize> {
    let Some(rname) = runner_name else {
        return Ok(0);
    };
    if !rname.starts_with("eph-") {
        return Ok(0);
    }
    let servers = list_ephemeral_servers(cfg).await?;
    let mut deleted = 0;
    for srv in servers {
        if srv.name == rname {
            delete_hcloud_server(cfg, &srv).await?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

fn parse_rfc3339_epoch_secs(iso: &str) -> Option<u64> {
    // Minimal RFC3339 parser for Hetzner timestamps like "2026-12-31T00:05:12+00:00" or "...Z"
    let bytes = iso.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let year: i64 = iso.get(0..4)?.parse().ok()?;
    let month: i64 = iso.get(5..7)?.parse().ok()?;
    let day: i64 = iso.get(8..10)?.parse().ok()?;
    let hour: i64 = iso.get(11..13)?.parse().ok()?;
    let min: i64 = iso.get(14..16)?.parse().ok()?;
    let sec: i64 = iso.get(17..19)?.parse().ok()?;
    // Civil days since 1970-01-01 (Howard Hinnant algorithm)
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + hour * 3600 + min * 60 + sec;
    if secs < 0 {
        None
    } else {
        Some(secs as u64)
    }
}

const RUNNER_BOOT_GRACE_SECS: u64 = 600;

#[derive(Debug, Clone, Deserialize)]
struct OrgRunner {
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    busy: bool,
}

#[derive(Debug, Deserialize)]
struct OrgRunnersResponse {
    #[serde(default)]
    runners: Vec<OrgRunner>,
}

async fn list_org_runners(
    cfg: &Config,
    servers: &[HcloudServer],
) -> Result<HashMap<String, OrgRunner>> {
    let mut all = HashMap::new();
    // Query each active ephemeral runner by name. The organization can retain
    // thousands of offline registrations, which would make a full listing slow
    // and could truncate the result, causing a live runner to look missing.
    for srv in servers {
        if !may_delete_server(srv) {
            continue;
        }
        if !srv
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(Error::RustError("unexpected ephemeral runner name".into()));
        }
        let url = format!(
            "https://api.github.com/orgs/{}/actions/runners?name={}&per_page=100",
            cfg.github_org, srv.name
        );
        let (status, text) = github_get(&url, &cfg.github_token).await?;
        if status != 200 {
            return Err(Error::RustError(format!(
                "github list runners failed: status={status}"
            )));
        }
        let parsed: OrgRunnersResponse =
            serde_json::from_str(&text).map_err(|e| Error::RustError(e.to_string()))?;
        for runner in parsed.runners {
            if runner.name == srv.name {
                all.insert(runner.name.clone(), runner);
            }
        }
    }
    Ok(all)
}

/// A VM covers its labeled job only while that job can still be taken by it.
/// JIT runners are not bound to the job they were created for. If the labeled
/// job is still queued and the runner is busy, the runner is executing a
/// different job, so the labeled job must be eligible for another VM.
fn job_is_covered_by_vm(
    labeled_job_queued: bool,
    runner: Option<&OrgRunner>,
    age_secs: u64,
) -> bool {
    if !labeled_job_queued {
        return false;
    }
    match runner {
        Some(r) if r.status == "online" && r.busy => false,
        Some(r) if r.status == "online" => true,
        _ => age_secs < RUNNER_BOOT_GRACE_SECS,
    }
}

fn replacement_limit_reached(labeled_vm_count: usize) -> bool {
    labeled_vm_count >= 2
}

fn should_reap_unregistered_runner(runner: Option<&OrgRunner>, age_secs: u64) -> bool {
    if age_secs < RUNNER_BOOT_GRACE_SECS {
        return false;
    }
    match runner {
        Some(r) if r.status == "online" => false,
        Some(_) => true,
        None => true,
    }
}

async fn run_reaper_and_reconciler(cfg: &Config) -> Result<()> {
    let now_secs = (Date::now().as_millis() / 1000) as u64;
    let servers = list_ephemeral_servers(cfg).await?;
    let mut surviving: Vec<HcloudServer> = Vec::new();
    let mut active_job_ids: HashSet<String> = HashSet::new();

    for srv in servers {
        let age_secs = parse_rfc3339_epoch_secs(&srv.created)
            .map(|c| now_secs.saturating_sub(c))
            .unwrap_or(0);
        let expired = age_secs >= cfg.max_vm_lifetime_secs;
        let powered_off = srv.status == "off";
        if expired || powered_off {
            console_log!(
                "reaping server {} ({}) expired={} off={}",
                srv.name,
                srv.id,
                expired,
                powered_off
            );
            let _ = delete_hcloud_server(cfg, &srv).await;
        } else {
            surviving.push(srv);
        }
    }

    // Reconcile queued ephemeral jobs across every page of queued and
    // in-progress runs, oldest job first, so older jobs are not starved by
    // the newest page when the queue is long.
    let mut candidates: Vec<QueuedEphemeralJob> = Vec::new();
    for repo in &cfg.watched_repos {
        for run_status in ["queued", "in_progress"] {
            let runs = match list_workflow_runs(cfg, repo, run_status).await {
                Ok(runs) => runs,
                Err(e) => {
                    console_error!(
                        "reconciler list runs failed for {} {}: {:?}",
                        repo,
                        run_status,
                        e
                    );
                    continue;
                }
            };
            for run in runs {
                let jobs = match list_workflow_jobs(cfg, repo, run.id).await {
                    Ok(jobs) => jobs,
                    Err(e) => {
                        console_error!(
                            "reconciler list jobs failed for {}/{}: {:?}",
                            repo,
                            run.id,
                            e
                        );
                        continue;
                    }
                };
                for job in jobs {
                    if job.status != "queued" || !has_ephemeral_label(&job.labels) {
                        continue;
                    }
                    let queued_at = if !job.created_at.is_empty() {
                        job.created_at
                    } else if !job.started_at.is_empty() {
                        job.started_at
                    } else {
                        run.created_at.clone()
                    };
                    candidates.push(QueuedEphemeralJob {
                        repo: repo.clone(),
                        job_id: job.id,
                        labels: job.labels,
                        queued_at,
                    });
                }
            }
        }
    }
    order_queued_jobs_oldest_first(&mut candidates);

    let queued_ids: HashSet<String> = candidates.iter().map(|j| j.job_id.to_string()).collect();
    let mut labeled_vm_counts: HashMap<String, usize> = HashMap::new();
    match list_org_runners(cfg, &surviving).await {
        Ok(runners) => {
            let mut kept = Vec::new();
            for srv in surviving {
                let age_secs = parse_rfc3339_epoch_secs(&srv.created)
                    .map(|c| now_secs.saturating_sub(c))
                    .unwrap_or(0);
                let runner = runners.get(&srv.name);
                let labeled = srv.labels.get("gh_job_id").cloned();
                let labeled_still_queued = labeled
                    .as_ref()
                    .map(|jid| queued_ids.contains(jid))
                    .unwrap_or(false);
                if should_reap_unregistered_runner(runner, age_secs) {
                    console_log!(
                        "reaping ephemeral server {} ({}) because its runner is offline or missing",
                        srv.name,
                        srv.id
                    );
                    let _ = delete_hcloud_server(cfg, &srv).await;
                    continue;
                }
                if let Some(jid) = labeled {
                    if labeled_still_queued {
                        *labeled_vm_counts.entry(jid.clone()).or_insert(0) += 1;
                        if job_is_covered_by_vm(true, runner, age_secs) {
                            active_job_ids.insert(jid);
                        }
                    }
                }
                kept.push(srv);
            }
            surviving = kept;
            for (jid, count) in &labeled_vm_counts {
                if replacement_limit_reached(*count) {
                    active_job_ids.insert(jid.clone());
                }
            }
        }
        Err(e) => {
            console_error!(
                "runner list failed, keeping label-based job coverage: {:?}",
                e
            );
            for srv in &surviving {
                if let Some(jid) = srv.labels.get("gh_job_id") {
                    active_job_ids.insert(jid.clone());
                }
            }
        }
    }

    let mut current_count = surviving.len();
    let mut light_only = false;
    for job in candidates {
        if current_count >= cfg.max_concurrent_vms {
            break;
        }
        let jid_str = job.job_id.to_string();
        if active_job_ids.contains(&jid_str) {
            continue;
        }
        // Use cores that are too few for an older standard job. This does not
        // take capacity away from that job.
        if light_only && !is_light_job(&job.labels) {
            continue;
        }
        match spawn_ephemeral_vm(
            cfg,
            &job.repo,
            job.job_id,
            &job.labels,
            &surviving,
            Some(&active_job_ids),
        )
        .await
        {
            Ok("spawned") => {
                console_log!(
                    "reconciler spawned ephemeral VM for {}/{}",
                    job.repo,
                    job.job_id
                );
                active_job_ids.insert(jid_str);
                current_count += 1;
            }
            Ok("light-only") => {
                light_only = true;
            }
            Ok("at-capacity") | Ok("limit-exceeded") => {
                console_log!(
                    "reconciler stopping this pass at job {}; remaining queued jobs stay queued",
                    job.job_id
                );
                break;
            }
            Ok(_) => {}
            Err(e) => {
                console_error!("reconciler spawn failed for {}: {:?}", job.job_id, e);
            }
        }
    }
    Ok(())
}

const GITHUB_PAGE_SIZE: usize = 100;
const GITHUB_MAX_PAGES: u32 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueuedEphemeralJob {
    repo: String,
    job_id: u64,
    labels: Vec<String>,
    queued_at: String,
}

fn order_queued_jobs_oldest_first(jobs: &mut [QueuedEphemeralJob]) {
    jobs.sort_by(|a, b| {
        let by_time = match (a.queued_at.is_empty(), b.queued_at.is_empty()) {
            (false, false) => a.queued_at.cmp(&b.queued_at),
            _ => std::cmp::Ordering::Equal,
        };
        by_time.then(a.job_id.cmp(&b.job_id))
    });
}

async fn list_workflow_runs(
    cfg: &Config,
    repo: &str,
    run_status: &str,
) -> Result<Vec<WorkflowRunItem>> {
    let mut all = Vec::new();
    for page in 1..=GITHUB_MAX_PAGES {
        let url = format!(
            "https://api.github.com/repos/{}/{}/actions/runs?status={}&per_page={}&page={}",
            cfg.github_org, repo, run_status, GITHUB_PAGE_SIZE, page
        );
        let (status, text) = github_get(&url, &cfg.github_token).await?;
        if status != 200 {
            return Err(Error::RustError(format!(
                "github list runs failed: status={status}"
            )));
        }
        let parsed: WorkflowRunsResponse =
            serde_json::from_str(&text).map_err(|e| Error::RustError(e.to_string()))?;
        let count = parsed.workflow_runs.len();
        all.extend(parsed.workflow_runs);
        if count < GITHUB_PAGE_SIZE {
            break;
        }
    }
    Ok(all)
}

async fn list_workflow_jobs(
    cfg: &Config,
    repo: &str,
    run_id: u64,
) -> Result<Vec<WorkflowJobDetail>> {
    let mut all = Vec::new();
    for page in 1..=GITHUB_MAX_PAGES {
        let url = format!(
            "https://api.github.com/repos/{}/{}/actions/runs/{}/jobs?per_page={}&page={}",
            cfg.github_org, repo, run_id, GITHUB_PAGE_SIZE, page
        );
        let (status, text) = github_get(&url, &cfg.github_token).await?;
        if status != 200 {
            return Err(Error::RustError(format!(
                "github list jobs failed: status={status}"
            )));
        }
        let parsed: WorkflowJobsResponse =
            serde_json::from_str(&text).map_err(|e| Error::RustError(e.to_string()))?;
        let count = parsed.jobs.len();
        all.extend(parsed.jobs);
        if count < GITHUB_PAGE_SIZE {
            break;
        }
    }
    Ok(all)
}

#[event(fetch)]
async fn fetch(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = req.path();
    if req.method() == Method::Get && path == "/healthz" {
        return Response::from_json(&HealthResponse {
            status: "ok",
            service: "tachyk-runner-controller",
        });
    }
    if req.method() != Method::Post || path != "/webhook" {
        return Response::error("not found", 404);
    }

    let mut cfg = Config::from_env(&env)?;
    cfg.resolve_github_token().await?;
    let sig_header = req
        .headers()
        .get("X-Hub-Signature-256")?
        .unwrap_or_default();
    let event_type = req.headers().get("X-GitHub-Event")?.unwrap_or_default();
    let body_bytes = req.bytes().await?;

    if !verify_github_signature(&cfg.webhook_secret, &body_bytes, &sig_header) {
        return Response::error("invalid signature", 401);
    }

    if event_type == "ping" {
        return Response::from_json(&serde_json::json!({ "ok": true, "event": "ping" }));
    }
    if event_type != "workflow_job" {
        return Response::from_json(&serde_json::json!({ "ignored": true, "event": event_type }));
    }

    let payload: WebhookPayload = serde_json::from_slice(&body_bytes)
        .map_err(|e| Error::RustError(format!("invalid json: {}", e)))?;
    let Some(repo) = payload.repository else {
        return Response::error("missing repository", 400);
    };
    let expected_prefix = format!("{}/", cfg.github_org);
    if !repo.full_name.starts_with(&expected_prefix) {
        return Response::error("forbidden organization", 403);
    }
    let Some(job) = payload.workflow_job else {
        return Response::error("missing workflow_job", 400);
    };
    if !has_ephemeral_label(&job.labels) {
        return Response::from_json(
            &serde_json::json!({ "ignored": true, "reason": "not-ephemeral" }),
        );
    }

    match payload.action.as_deref() {
        Some("queued") => {
            let mut defer = false;
            let mut repos: Vec<&str> = vec![repo.name.as_str()];
            if repo.name != "tachyk" && cfg.watched_repos.iter().any(|r| r == "tachyk") {
                repos.push("tachyk");
            }
            for watched in repos {
                let url = format!(
                    "https://api.github.com/repos/{}/{}/actions/runs?status=queued&per_page=100",
                    cfg.github_org, watched
                );
                match github_get(&url, &cfg.github_token).await {
                    Ok((200, text)) => match serde_json::from_str::<WorkflowRunsResponse>(&text) {
                        Ok(parsed) => {
                            if watched != repo.name {
                                defer |= !parsed.workflow_runs.is_empty();
                            } else {
                                defer |= has_older_queued_run(&parsed.workflow_runs, job.run_id);
                            }
                        }
                        Err(_) => defer = true,
                    },
                    _ => defer = true,
                }
                if defer {
                    break;
                }
            }
            let outcome = if defer {
                "deferred-to-reconciler"
            } else {
                let servers = list_ephemeral_servers(&cfg).await?;
                match spawn_ephemeral_vm(&cfg, &repo.name, job.id, &job.labels, &servers, None)
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(e) => {
                        console_error!("webhook spawn failed for {}: {:?}", job.id, e);
                        "spawn-failed"
                    }
                }
            };
            Response::from_json(
                &serde_json::json!({ "ok": true, "job_id": job.id, "outcome": outcome }),
            )
        }
        Some("completed") => {
            let deleted = delete_vm_for_completed_job(&cfg, job.runner_name.as_deref()).await?;
            Response::from_json(
                &serde_json::json!({ "ok": true, "job_id": job.id, "runner_name": job.runner_name, "deleted": deleted }),
            )
        }
        other => Response::from_json(&serde_json::json!({ "ignored": true, "action": other })),
    }
}

#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    match Config::from_env(&env) {
        Ok(mut cfg) => {
            if let Err(e) = cfg.resolve_github_token().await {
                console_error!("github credential error: {:?}", e);
                return;
            }
            if let Err(e) = run_reaper_and_reconciler(&cfg).await {
                console_error!("scheduled reaper/reconciler error: {:?}", e);
            }
        }
        Err(e) => {
            console_error!("config error in scheduled handler: {:?}", e);
        }
    }
}

#[cfg(test)]
mod delete_guard_tests {
    use super::*;

    fn server(id: u64, name: &str, managed_by: Option<&str>, role: Option<&str>) -> HcloudServer {
        let mut labels = HashMap::new();
        if let Some(v) = managed_by {
            labels.insert("managed_by".to_string(), v.to_string());
        }
        if let Some(v) = role {
            labels.insert("role".to_string(), v.to_string());
        }
        HcloudServer {
            id,
            name: name.to_string(),
            status: "running".to_string(),
            created: "2026-12-31T00:00:00+00:00".to_string(),
            labels,
            server_type: HcloudServerType::default(),
        }
    }

    #[test]
    fn allows_controller_managed_ephemeral_server() {
        let s = server(
            183_999_001,
            "eph-163669249445-386",
            Some("tachyk-runner-controller"),
            Some("tachyk-ephemeral-runner"),
        );
        assert!(may_delete_server(&s));
    }

    #[test]
    fn denies_protected_server_ids_even_with_ephemeral_labels() {
        for id in [
            42_307_980,
            183_209_323,
            183_885_362,
            183_885_369,
            183_892_402,
            183_892_411,
            183_892_414,
            183_893_356,
        ] {
            let s = server(
                id,
                "eph-1-1",
                Some("tachyk-runner-controller"),
                Some("tachyk-ephemeral-runner"),
            );
            assert!(!may_delete_server(&s), "protected id {id} must be denied");
        }
    }

    #[test]
    fn denies_tachyk_metrics_server_even_with_ephemeral_labels() {
        let by_id = server(
            183_893_356,
            "eph-9-9",
            Some("tachyk-runner-controller"),
            Some("tachyk-ephemeral-runner"),
        );
        assert!(!may_delete_server(&by_id));
        let by_name = server(
            183_999_010,
            "tachyk-metrics",
            Some("tachyk-runner-controller"),
            Some("tachyk-ephemeral-runner"),
        );
        assert!(!may_delete_server(&by_name));
        let mut permanent = server(
            183_999_011,
            "eph-10-10",
            Some("tachyk-runner-controller"),
            Some("tachyk-ephemeral-runner"),
        );
        permanent
            .labels
            .insert("permanent".to_string(), "true".to_string());
        assert!(!may_delete_server(&permanent));
        let metrics_role = server(
            183_999_012,
            "eph-11-11",
            Some("tachyk-runner-controller"),
            Some("tachyk-metrics"),
        );
        assert!(!may_delete_server(&metrics_role));
    }

    #[test]
    fn denies_protected_metrics_firewall() {
        assert!(PROTECTED_FIREWALL_IDS.contains(&12_541_856));
        assert!(PROTECTED_FIREWALL_IDS.contains(&12_541_428));
        assert!(!may_modify_firewall(12_541_856));
        assert!(!may_modify_firewall(12_541_428));
        assert!(may_modify_firewall(1));
        assert!(!may_attach_firewall(12_541_856));
        assert!(may_attach_firewall(12_541_428));
    }

    #[test]
    fn denies_persistent_runner_names() {
        for name in [
            "hetzner-4",
            "tachyk-metrics",
            "tachyk-obs",
            "gb353-platform-live",
            "gb366-bench-1",
        ] {
            let s = server(
                183_999_002,
                name,
                Some("tachyk-runner-controller"),
                Some("tachyk-ephemeral-runner"),
            );
            assert!(!may_delete_server(&s), "{name} must be denied");
        }
    }

    #[test]
    fn denies_missing_or_foreign_managed_by_label() {
        let missing = server(
            183_999_003,
            "eph-2-2",
            None,
            Some("tachyk-ephemeral-runner"),
        );
        let foreign = server(
            183_999_004,
            "eph-3-3",
            Some("someone-else"),
            Some("tachyk-ephemeral-runner"),
        );
        assert!(!may_delete_server(&missing));
        assert!(!may_delete_server(&foreign));
    }

    #[test]
    fn denies_non_ephemeral_name_or_role() {
        let name = server(
            183_999_005,
            "gb366-bench-1",
            Some("tachyk-runner-controller"),
            Some("tachyk-ephemeral-runner"),
        );
        let role = server(
            183_999_006,
            "eph-4-4",
            Some("tachyk-runner-controller"),
            Some("tachyk-persistent-runner"),
        );
        assert!(!may_delete_server(&name));
        assert!(!may_delete_server(&role));
    }
}

#[cfg(test)]
mod github_app_jwt_tests {
    use super::*;
    use base64::Engine;
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::Verifier;
    use rsa::{pkcs1v15::VerifyingKey, PrivateKey};

    fn throwaway_key() -> String {
        let out = std::process::Command::new("openssl")
            .args(["genrsa", "2048"])
            .output()
            .expect("openssl genrsa");
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }

    #[test]
    fn jwt_is_rs256_and_verifies() {
        let pem = throwaway_key();
        let jwt = github_app_jwt("12345", &pem, 1_800_000_000).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[0])
            .unwrap();
        assert_eq!(header, br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["iss"], "12345");
        assert_eq!(
            claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
            600
        );
        let key = PrivateKey::from_pkcs8_pem(&pem)
            .or_else(|_| PrivateKey::from_pkcs1_pem(&pem))
            .unwrap();
        let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[2])
            .unwrap();
        let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice()).unwrap();
        let verifier = VerifyingKey::<rsa::sha2::Sha256>::new(key.to_public_key());
        let input = format!("{}.{}", parts[0], parts[1]);
        verifier.verify(input.as_bytes(), &sig).unwrap();
    }

    #[test]
    fn jwt_rejects_invalid_private_key() {
        assert!(github_app_jwt("1", "not a pem", 1_800_000_000).is_err());
    }
}

#[cfg(test)]
mod reconcile_order_tests {
    use super::*;

    fn job(id: u64, queued_at: &str) -> QueuedEphemeralJob {
        QueuedEphemeralJob {
            repo: "tachyk".to_string(),
            job_id: id,
            labels: vec!["tachyk-ephemeral".to_string()],
            queued_at: queued_at.to_string(),
        }
    }

    #[test]
    fn orders_queued_jobs_oldest_first_across_pages() {
        let mut jobs = vec![
            job(300, "2026-12-31T00:50:00Z"),
            job(100, "2026-12-31T00:10:00Z"),
            job(200, "2026-12-31T00:30:00Z"),
            job(150, "2026-12-31T00:10:00Z"),
        ];
        order_queued_jobs_oldest_first(&mut jobs);
        let ids: Vec<u64> = jobs.iter().map(|j| j.job_id).collect();
        assert_eq!(ids, vec![100, 150, 200, 300]);
    }

    #[test]
    fn falls_back_to_job_id_when_timestamps_are_missing() {
        let mut jobs = vec![job(9, ""), job(2, ""), job(5, "")];
        order_queued_jobs_oldest_first(&mut jobs);
        let ids: Vec<u64> = jobs.iter().map(|j| j.job_id).collect();
        assert_eq!(ids, vec![2, 5, 9]);
    }
}

#[cfg(test)]
mod github_backoff_tests {
    use super::*;

    #[test]
    fn backoff_honors_retry_after_and_caps_wait() {
        assert_eq!(github_backoff_ms(0, Some(2)), 2000);
        assert_eq!(github_backoff_ms(0, Some(120)), 30_000);
        assert_eq!(github_backoff_ms(0, None), 500);
        assert_eq!(github_backoff_ms(1, None), 1000);
        assert_eq!(github_backoff_ms(8, None), 8000);
        assert!(is_github_rate_limited(403));
        assert!(is_github_rate_limited(429));
        assert!(!is_github_rate_limited(200));
    }
}

#[cfg(test)]
mod shared_core_tests {
    use super::*;

    fn typed(name: &str, cores: u32, cpu_type: &str) -> HcloudServer {
        HcloudServer {
            id: 1,
            name: name.to_string(),
            status: "running".to_string(),
            created: "2026-12-31T00:00:00+00:00".to_string(),
            labels: HashMap::new(),
            server_type: HcloudServerType {
                cores,
                cpu_type: cpu_type.to_string(),
            },
        }
    }

    #[test]
    fn shared_core_budget_counts_persistent_and_ephemeral_cores() {
        let servers = vec![
            typed("hetzner-4", 4, "shared"),
            typed("cloud.eu.fastnetworks.biz", 3, "shared"),
            typed("gb353-flux-live", 4, "dedicated"),
            typed("eph-1", 4, "shared"),
        ];
        assert_eq!(shared_cores_in_use(&servers), 11);
    }

    #[test]
    fn refuses_cx33_when_remaining_shared_cores_are_below_four() {
        let mut servers = Vec::new();
        for _ in 0..29 {
            servers.push(typed("eph", 4, "shared"));
        }
        servers.push(typed("cloud.eu.fastnetworks.biz", 3, "shared"));
        assert_eq!(shared_cores_in_use(&servers), 119);
        // The previous ceiling no longer blocks another VM.
        assert!(shared_core_budget_allows(&servers, EPHEMERAL_X64_CORES));
        for _ in 0..30 {
            servers.push(typed("eph", 4, "shared"));
        }
        assert_eq!(shared_cores_in_use(&servers), 239);
        assert!(!shared_core_budget_allows(&servers, EPHEMERAL_X64_CORES));
        servers.retain(|s| s.name != "cloud.eu.fastnetworks.biz");
        // 236 + 4 = 240, exactly at the limit, still allowed.
        assert_eq!(shared_cores_in_use(&servers), 236);
        assert!(shared_core_budget_allows(&servers, EPHEMERAL_X64_CORES));
    }

    #[test]
    fn detects_shared_core_limit_errors() {
        let body = r#"{"error":{"code":"resource_limit_exceeded","message":"shared core limit exceeded","details":{"limits":[{"name":"server_shared_cores_limit"}]}}}"#;
        assert!(is_hetzner_limit_error(403, body));
        assert!(!is_hetzner_limit_error(412, "resource_unavailable"));
        assert!(!is_hetzner_limit_error(201, body));
    }
}

#[cfg(test)]
mod stranded_job_tests {
    use super::*;

    fn runner(status: &str, busy: bool) -> OrgRunner {
        OrgRunner {
            name: "eph-1".into(),
            status: status.into(),
            busy,
        }
    }

    #[test]
    fn busy_runner_does_not_cover_its_still_queued_labeled_job() {
        let busy = runner("online", true);
        assert!(!job_is_covered_by_vm(true, Some(&busy), 30));
    }

    #[test]
    fn idle_online_runner_still_covers_its_queued_labeled_job() {
        let idle = runner("online", false);
        assert!(job_is_covered_by_vm(true, Some(&idle), 30));
    }

    #[test]
    fn booting_runner_covers_job_until_grace_expires() {
        assert!(job_is_covered_by_vm(true, None, 60));
        assert!(!job_is_covered_by_vm(true, None, RUNNER_BOOT_GRACE_SECS));
        let offline = runner("offline", false);
        assert!(job_is_covered_by_vm(true, Some(&offline), 60));
        assert!(!job_is_covered_by_vm(
            true,
            Some(&offline),
            RUNNER_BOOT_GRACE_SECS + 1
        ));
    }

    #[test]
    fn reaps_offline_or_missing_runner_only_after_boot_grace() {
        let offline = runner("offline", false);
        assert!(!should_reap_unregistered_runner(Some(&offline), 60));
        assert!(should_reap_unregistered_runner(
            Some(&offline),
            RUNNER_BOOT_GRACE_SECS
        ));
        assert!(should_reap_unregistered_runner(
            None,
            RUNNER_BOOT_GRACE_SECS
        ));
        let online = runner("online", true);
        assert!(!should_reap_unregistered_runner(
            Some(&online),
            RUNNER_BOOT_GRACE_SECS + 50
        ));
    }
}

#[cfg(test)]
mod replacement_limit_tests {
    use super::*;
    #[test]
    fn two_vms_for_one_queued_job_stop_further_replacements() {
        assert!(!replacement_limit_reached(1));
        assert!(replacement_limit_reached(2));
        assert!(replacement_limit_reached(3));
    }
}

#[cfg(test)]
mod fresh_capacity_and_fifo_tests {
    use super::*;

    #[test]
    fn defers_new_webhook_jobs_when_older_runs_are_queued() {
        let runs = vec![
            WorkflowRunItem {
                id: 10,
                created_at: String::new(),
            },
            WorkflowRunItem {
                id: 20,
                created_at: String::new(),
            },
        ];
        assert!(!has_older_queued_run(&[], 20));
        assert!(!has_older_queued_run(&runs[..1], 10));
        assert!(has_older_queued_run(&runs, 20));
        assert!(!has_older_queued_run(&runs[1..], 20));
        assert!(has_older_queued_run(&runs, 0));
    }

    #[test]
    fn counts_only_ephemeral_servers_in_fresh_project_inventory() {
        let make = |name: &str, role: &str| {
            let mut labels = HashMap::new();
            labels.insert("role".to_string(), role.to_string());
            HcloudServer {
                id: 1,
                name: name.to_string(),
                status: "running".to_string(),
                created: String::new(),
                labels,
                server_type: HcloudServerType::default(),
            }
        };
        let servers = vec![
            make("eph-1-1", EPHEMERAL_ROLE),
            make("hetzner-4", "persistent"),
            make("eph-2-1", EPHEMERAL_ROLE),
        ];
        assert_eq!(fresh_ephemeral_count(&servers), 2);
    }
    fn label_list(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn light_jobs_use_two_cores_and_cannot_receive_heavy_jobs() {
        let light = label_list(&[
            "self-hosted",
            "Linux",
            "X64",
            "hetzner",
            "tachyk-ephemeral-light",
        ]);
        let heavy = label_list(&["self-hosted", "Linux", "X64", "hetzner", "tachyk-ephemeral"]);
        assert!(has_ephemeral_label(&light));
        assert!(has_ephemeral_label(&heavy));
        assert!(!has_ephemeral_label(&label_list(&[
            "self-hosted",
            "tachyk"
        ])));
        assert!(is_light_job(&light));
        assert!(!is_light_job(&heavy));

        let light_runner = runner_labels(Arch::X64, true);
        let heavy_runner = runner_labels(Arch::X64, false);
        assert!(light.iter().all(|l| light_runner.contains(&l.as_str())));
        assert!(heavy.iter().all(|l| heavy_runner.contains(&l.as_str())));
        assert!(!heavy.iter().all(|l| light_runner.contains(&l.as_str())));
        assert!(!light.iter().all(|l| heavy_runner.contains(&l.as_str())));
        for labels in [light_runner, heavy_runner] {
            assert!(!labels.contains(&"tachyk"));
        }
        assert_eq!(server_types_for(Arch::X64, true), &["cx23", "cpx22"]);
        assert_eq!(server_types_for(Arch::X64, false), &["cx33", "cpx32"]);
        assert_eq!(server_types_for(Arch::Arm64, false), &["cax21"]);
    }

    #[test]
    fn falls_back_only_when_server_type_is_unavailable() {
        assert!(is_resource_unavailable(
            412,
            r#"{"error":{"code":"resource_unavailable","message":"error during placement"}}"#
        ));
        assert!(!is_resource_unavailable(
            403,
            r#"{"error":{"code":"resource_limit_exceeded","message":"server_shared_cores_limit"}}"#
        ));
        assert!(!is_resource_unavailable(500, "internal error"));
        assert!(!is_resource_unavailable(
            409,
            r#"{"error":{"code":"uniqueness_error"}}"#
        ));
    }
}

#[cfg(test)]
mod no_login_tests {
    use super::*;

    #[test]
    fn server_payload_attaches_nologin_ssh_key() {
        let cfg = Config {
            github_org: "tachyk".into(),
            runner_group_id: 3,
            hetzner_firewall_id: 12_541_428,
            hetzner_ssh_key_id: parse_nologin_ssh_key("134579073").unwrap(),
            max_concurrent_vms: 38,
            max_vm_lifetime_secs: 7200,
            watched_repos: vec![],
            github_token: String::new(),
            github_app_id: None,
            github_app_installation_id: None,
            github_app_private_key: None,
            hcloud_token: String::new(),
            webhook_secret: String::new(),
        };
        for server_type in ["cx33", "cpx32", "cx23", "cpx22", "cax21"] {
            let cloud_init = build_ephemeral_cloud_init(Arch::X64, "test");
            let payload = build_server_payload(
                "eph-1-1",
                server_type,
                "fsn1",
                &cfg,
                "1",
                "tachyk",
                &cloud_init,
            );
            assert_eq!(payload["ssh_keys"], serde_json::json!([134579073u64]));
        }
        for invalid in [
            "",
            "0",
            "invalid",
            "10681403",
            "16366118",
            "134412143",
            "134563451",
        ] {
            assert!(parse_nologin_ssh_key(invalid).is_err(), "{invalid}");
        }
        assert!(root_password_is_null(r#"{"root_password":null}"#));
        assert!(!root_password_is_null(r#"{"root_password":"generated"}"#));
        assert!(!root_password_is_null("{}"));
    }

    #[test]
    fn cloud_init_disables_ssh_passwords_and_root_login() {
        for arch in [Arch::X64, Arch::Arm64] {
            let cloud_init = build_ephemeral_cloud_init(arch, "test");
            for expected in [
                "disable_root: true",
                "ssh_pwauth: false",
                "PasswordAuthentication no",
                "KbdInteractiveAuthentication no",
                "PermitRootLogin no",
                "passwd --lock root",
                "systemctl disable --now ssh.service ssh.socket",
            ] {
                assert!(cloud_init.contains(expected), "{expected}");
            }
        }
    }
}
