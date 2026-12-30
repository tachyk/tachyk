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
    labels: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct JitConfigResponse {
    encoded_jit_config: String,
}

#[derive(Debug, Deserialize)]
struct HcloudServersResponse {
    servers: Vec<HcloudServer>,
}

#[derive(Debug, Deserialize)]
struct HcloudServer {
    id: u64,
    name: String,
    status: String,
    created: String,
    #[serde(default)]
    labels: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct WorkflowRunsResponse {
    #[serde(default)]
    workflow_runs: Vec<WorkflowRunItem>,
}

#[derive(Debug, Deserialize)]
struct WorkflowRunItem {
    id: u64,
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
    max_concurrent_vms: usize,
    max_vm_lifetime_secs: u64,
    watched_repos: Vec<String>,
    github_token: String,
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
        let github_token = env.secret("GITHUB_TOKEN")?.to_string();
        let hcloud_token = env.secret("HCLOUD_TOKEN")?.to_string();
        let webhook_secret = env.secret("WEBHOOK_SECRET")?.to_string();
        Ok(Self {
            github_org,
            runner_group_id,
            hetzner_firewall_id,
            max_concurrent_vms,
            max_vm_lifetime_secs,
            watched_repos,
            github_token,
            hcloud_token,
            webhook_secret,
        })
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
    labels
        .iter()
        .any(|l| l.eq_ignore_ascii_case(EPHEMERAL_LABEL))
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
      timeout 6600 su - runner -c "cd /home/runner/actions-runner && ./run.sh --jitconfig '$JIT_VAL'" || true

runcmd:
  - sysctl --system
  - systemctl disable --now ssh.service ssh.socket || true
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

async fn delete_hcloud_server(cfg: &Config, server_id: u64) -> Result<()> {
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

async fn generate_jit_config(cfg: &Config, job_id: u64, arch: Arch) -> Result<String> {
    let url = format!(
        "https://api.github.com/orgs/{}/actions/runners/generate-jitconfig",
        cfg.github_org
    );
    let labels = match arch {
        Arch::X64 => vec!["self-hosted", "Linux", "X64", "hetzner", EPHEMERAL_LABEL],
        Arch::Arm64 => vec!["self-hosted", "Linux", "ARM64", "hetzner", EPHEMERAL_LABEL],
    };
    let payload = serde_json::json!({
        "name": format!("eph-{}", job_id),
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
) -> Result<&'static str> {
    let job_id_str = job_id.to_string();
    if existing_servers
        .iter()
        .any(|s| s.labels.get("gh_job_id").map(String::as_str) == Some(job_id_str.as_str()))
    {
        return Ok("already-exists");
    }
    if existing_servers.len() >= cfg.max_concurrent_vms {
        return Ok("at-capacity");
    }

    let arch = detect_arch(labels);
    let jit_config = generate_jit_config(cfg, job_id, arch).await?;
    let user_data = build_ephemeral_cloud_init(arch, &jit_config);

    let server_type = match arch {
        Arch::X64 => "cx33",
        Arch::Arm64 => "cax21",
    };
    let location = if job_id % 2 == 0 { "fsn1" } else { "nbg1" };
    let payload = serde_json::json!({
        "name": format!("eph-{}", job_id),
        "server_type": server_type,
        "image": "ubuntu-24.04",
        "location": location,
        "firewalls": [{ "firewall": cfg.hetzner_firewall_id }],
        "labels": {
            "role": EPHEMERAL_ROLE,
            "gh_job_id": job_id_str,
            "gh_repo": sanitize_label_value(repo_name),
            "managed_by": "tachyk-runner-controller"
        },
        "user_data": user_data
    });

    let (status, _text) = http_json(
        Method::Post,
        "https://api.hetzner.cloud/v1/servers",
        &cfg.hcloud_token,
        "tachyk-runner-controller/0.1",
        Some(payload.to_string()),
    )
    .await?;
    if status != 201 {
        return Err(Error::RustError(format!(
            "hetzner create server failed for job {}: status={}",
            job_id, status
        )));
    }
    Ok("spawned")
}

async fn delete_vm_for_job(cfg: &Config, job_id: u64) -> Result<usize> {
    let servers = list_ephemeral_servers(cfg).await?;
    let job_id_str = job_id.to_string();
    let mut deleted = 0;
    for srv in servers {
        if srv.labels.get("gh_job_id").map(String::as_str) == Some(job_id_str.as_str()) {
            delete_hcloud_server(cfg, srv.id).await?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

async fn github_job_is_completed(cfg: &Config, repo: &str, job_id: &str) -> bool {
    let url = format!(
        "https://api.github.com/repos/{}/{}/actions/jobs/{}",
        cfg.github_org, repo, job_id
    );
    match http_json(
        Method::Get,
        &url,
        &cfg.github_token,
        "tachyk-runner-controller/0.1",
        None,
    )
    .await
    {
        Ok((404, _)) => true,
        Ok((200, text)) => serde_json::from_str::<WorkflowJobDetail>(&text)
            .map(|j| j.status == "completed")
            .unwrap_or(false),
        _ => false,
    }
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
        let job_done = match (srv.labels.get("gh_repo"), srv.labels.get("gh_job_id")) {
            (Some(repo), Some(jid)) => github_job_is_completed(cfg, repo, jid).await,
            _ => false,
        };

        if expired || powered_off || job_done {
            console_log!(
                "reaping server {} ({}) expired={} off={} done={}",
                srv.name,
                srv.id,
                expired,
                powered_off,
                job_done
            );
            let _ = delete_hcloud_server(cfg, srv.id).await;
        } else {
            if let Some(jid) = srv.labels.get("gh_job_id") {
                active_job_ids.insert(jid.clone());
            }
            surviving.push(srv);
        }
    }

    // Reconcile any queued ephemeral jobs that missed a webhook or waited on capacity
    let mut current_count = surviving.len();
    for repo in &cfg.watched_repos {
        if current_count >= cfg.max_concurrent_vms {
            break;
        }
        for run_status in ["queued", "in_progress"] {
            if current_count >= cfg.max_concurrent_vms {
                break;
            }
            let runs_url = format!(
                "https://api.github.com/repos/{}/{}/actions/runs?status={}&per_page=20",
                cfg.github_org, repo, run_status
            );
            let Ok((200, runs_text)) = http_json(
                Method::Get,
                &runs_url,
                &cfg.github_token,
                "tachyk-runner-controller/0.1",
                None,
            )
            .await
            else {
                continue;
            };
            let Ok(runs) = serde_json::from_str::<WorkflowRunsResponse>(&runs_text) else {
                continue;
            };
            for run in runs.workflow_runs {
                if current_count >= cfg.max_concurrent_vms {
                    break;
                }
                let jobs_url = format!(
                    "https://api.github.com/repos/{}/{}/actions/runs/{}/jobs?per_page=30",
                    cfg.github_org, repo, run.id
                );
                let Ok((200, jobs_text)) = http_json(
                    Method::Get,
                    &jobs_url,
                    &cfg.github_token,
                    "tachyk-runner-controller/0.1",
                    None,
                )
                .await
                else {
                    continue;
                };
                let Ok(jobs) = serde_json::from_str::<WorkflowJobsResponse>(&jobs_text) else {
                    continue;
                };
                for job in jobs.jobs {
                    if current_count >= cfg.max_concurrent_vms {
                        break;
                    }
                    if job.status != "queued" || !has_ephemeral_label(&job.labels) {
                        continue;
                    }
                    let jid_str = job.id.to_string();
                    if active_job_ids.contains(&jid_str) {
                        continue;
                    }
                    match spawn_ephemeral_vm(cfg, repo, job.id, &job.labels, &surviving).await {
                        Ok("spawned") => {
                            console_log!("reconciler spawned ephemeral VM for {}/{}", repo, job.id);
                            active_job_ids.insert(jid_str);
                            current_count += 1;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            console_error!("reconciler spawn failed for {}: {:?}", job.id, e);
                        }
                    }
                }
            }
        }
    }
    Ok(())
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

    let cfg = Config::from_env(&env)?;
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
            let servers = list_ephemeral_servers(&cfg).await?;
            let outcome =
                spawn_ephemeral_vm(&cfg, &repo.name, job.id, &job.labels, &servers).await?;
            Response::from_json(
                &serde_json::json!({ "ok": true, "job_id": job.id, "outcome": outcome }),
            )
        }
        Some("completed") => {
            let deleted = delete_vm_for_job(&cfg, job.id).await?;
            Response::from_json(
                &serde_json::json!({ "ok": true, "job_id": job.id, "deleted": deleted }),
            )
        }
        other => Response::from_json(&serde_json::json!({ "ignored": true, "action": other })),
    }
}

#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    match Config::from_env(&env) {
        Ok(cfg) => {
            if let Err(e) = run_reaper_and_reconciler(&cfg).await {
                console_error!("scheduled reaper/reconciler error: {:?}", e);
            }
        }
        Err(e) => {
            console_error!("config error in scheduled handler: {:?}", e);
        }
    }
}
