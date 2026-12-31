//! Pure-Rust engineering & CI runner metrics collector and Grafana dashboard provisioner.
//!
//! Subcommands:
//! - `cargo xtask dev-metrics runner-load [--daemon] [--interval-secs 30]`
//! - `cargo xtask dev-metrics collect [--backfill-days 30] [--root <dir>] [--engineering-only]`
//! - `cargo xtask dev-metrics provision-dashboards [--dir deploy/observability/dashboards]`
//!
//! Environment variables (never logged):
//! - `GITHUB_TOKEN`: GitHub API token (read-only for org runners, actions, PRs, alerts, releases)
//! - `HCLOUD_TOKEN`: Hetzner Cloud API token (read-only for servers and server metrics)
//! - `METRICS_WRITE_URL`: VictoriaMetrics Prometheus import URL
//!   (e.g. `http://127.0.0.1:8428/api/v1/import/prometheus` or `https://<host>/api/v1/import/prometheus`)
//! - `METRICS_WRITE_USER` / `METRICS_WRITE_PASSWORD`: optional Basic Auth for remote write
//! - `METRICS_CA_CERT_PEM` / `METRICS_CA_CERT_PATH`: optional PEM CA cert for TLS pinning
//! - `GRAFANA_URL`: HTTPS Grafana base URL (e.g. `https://obs.tachyk.dev`)
//! - `GRAFANA_TOKEN`: Grafana service account / API bearer token

#[path = "crm_analytics.rs"]
mod crm;
#[path = "dev_metrics_ext.rs"]
mod ext;
#[path = "github_cache.rs"]
mod github_cache;
#[path = "grafana_security.rs"]
mod grafana;

use base64::Engine;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ORG: &str = "tachyk";

/// Hetzner Cloud project limit for shared vCPUs (raised from 120 to 240 on 2026-12-31).
const HETZNER_SHARED_CORE_LIMIT: u64 = 240;

const TRACKED_REPOS: &[&str] = &[
    "tachyk",
    "terraform-null-tachyk",
    ".github",
    "benchmarks",
    "tachyk-enterprise",
    "decisions",
    "tachyk-com",
    "tachyk-dev",
    "tachyk-crm",
];

const PUBLIC_REPOS: &[&str] = &["tachyk", "terraform-null-tachyk", ".github", "benchmarks"];

pub fn run(root: &Path, args: &[String]) -> bool {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("dev-metrics: failed to build tokio runtime: {e}");
            return false;
        }
    };

    rt.block_on(async {
        match args.first().map(String::as_str) {
            Some("runner-load") => run_runner_load(&args[1..]).await,
            Some("collect") => run_collect(root, &args[1..]).await,
            Some("provision-dashboards") => run_provision_dashboards(root, &args[1..]).await,
            Some("provision-alerts") => ext::run_provision_alerts(root, &args[1..]).await,
            Some("costs-uptime") => run_costs_uptime().await,
            Some("crm-analytics") => crm::run().await,
            _ => {
                eprintln!(
                    "usage: cargo xtask dev-metrics <runner-load [--daemon] [--interval-secs 30] | collect [--backfill-days 30] [--root <dir>] [--engineering-only] | provision-dashboards [--dir <path>]>"
                );
                false
            }
        }
    })
}

pub(crate) fn configured_github_token() -> String {
    env::var("METRICS_GITHUB_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| env::var("GITHUB_TOKEN").unwrap_or_default())
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Escape Prometheus label values per exposition format.
fn esc_label(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn fmt_metric(
    name: &str,
    labels: &[(&str, &str)],
    value: f64,
    ts_ms: Option<i64>,
) -> String {
    let mut line = String::with_capacity(name.len() + 64);
    line.push_str(name);
    if !labels.is_empty() {
        line.push('{');
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 {
                line.push(',');
            }
            line.push_str(k);
            line.push_str("=\"");
            line.push_str(&esc_label(v));
            line.push('"');
        }
        line.push('}');
    }
    line.push(' ');
    if value.is_finite() {
        if (value - value.round()).abs() < 1e-9 && value.abs() < 1e15 {
            line.push_str(&format!("{}", value.round() as i64));
        } else {
            line.push_str(&format!("{value:.4}"));
        }
    } else {
        line.push('0');
    }
    if let Some(ts) = ts_ms {
        line.push(' ');
        line.push_str(&ts.to_string());
    }
    line
}

/// Minimal ISO-8601 UTC timestamp parser (`YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DD HH:MM`).
pub(crate) fn parse_iso8601_secs(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if trimmed.len() < 10 {
        return None;
    }
    let y: i64 = trimmed.get(0..4)?.parse().ok()?;
    let m: i64 = trimmed.get(5..7)?.parse().ok()?;
    let d: i64 = trimmed.get(8..10)?.parse().ok()?;
    let (hh, mm, ss) = if trimmed.len() >= 19 {
        (
            trimmed.get(11..13)?.parse::<i64>().ok()?,
            trimmed.get(14..16)?.parse::<i64>().ok()?,
            trimmed.get(17..19)?.parse::<i64>().ok()?,
        )
    } else if trimmed.len() >= 16 {
        (
            trimmed.get(11..13)?.parse::<i64>().ok()?,
            trimmed.get(14..16)?.parse::<i64>().ok()?,
            0,
        )
    } else {
        (0, 0, 0)
    };
    let days = days_from_civil(y, m, d)?;
    Some(days * 86_400 + hh * 3_600 + mm * 60 + ss)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

pub(crate) fn format_iso8601_utc(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let rem = epoch_secs.rem_euclid(86_400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y_final = if m <= 2 { y + 1 } else { y };
    format!("{y_final:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

pub(crate) fn build_http_client(extra_ca_pem: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("tachyk-dev-metrics/1.0");
    if let Some(pem) = extra_ca_pem {
        let cert = reqwest::Certificate::from_pem(pem.as_bytes())
            .map_err(|e| format!("invalid METRICS_CA_CERT: {e}"))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

pub(crate) fn load_ca_cert_pem() -> Result<Option<String>, String> {
    if let Ok(pem) = env::var("METRICS_CA_CERT_PEM") {
        let t = pem.trim();
        if !t.is_empty() {
            return Ok(Some(t.to_string()));
        }
    }
    if let Ok(path) = env::var("METRICS_CA_CERT_PATH") {
        let t = path.trim();
        if !t.is_empty() {
            let content = fs::read_to_string(t)
                .map_err(|e| format!("cannot read METRICS_CA_CERT_PATH {t}: {e}"))?;
            return Ok(Some(content));
        }
    }
    Ok(None)
}

pub(crate) async fn gh_get_json(
    client: &reqwest::Client,
    token: &str,
    url: &str,
) -> Result<Value, String> {
    github_cache::get(client, token, url).await
}

pub(crate) async fn hcloud_get_json(
    client: &reqwest::Client,
    token: &str,
    url: &str,
) -> Result<Value, String> {
    let val = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| "invalid HCLOUD_TOKEN header".to_string())?;
    let resp = client
        .get(url)
        .header(AUTHORIZATION, val)
        .send()
        .await
        .map_err(|e| format!("GET {url} failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("GET {url} returned HTTP {}", status.as_u16()));
    }
    resp.json::<Value>()
        .await
        .map_err(|e| format!("invalid JSON from {url}: {e}"))
}

pub(crate) async fn push_metrics(client: &reqwest::Client, lines: &[String]) -> Result<(), String> {
    if lines.is_empty() {
        return Ok(());
    }
    let url = env::var("METRICS_WRITE_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8428/api/v1/import/prometheus".to_string());
    let mut req = client
        .post(&url)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8");
    let user = env::var("METRICS_WRITE_USER").unwrap_or_default();
    let pass = env::var("METRICS_WRITE_PASSWORD").unwrap_or_default();
    if !user.is_empty() && !pass.is_empty() {
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        let hv = HeaderValue::from_str(&format!("Basic {encoded}"))
            .map_err(|_| "invalid basic auth header".to_string())?;
        req = req.header(AUTHORIZATION, hv);
    }
    let body = lines.join("\n") + "\n";
    let resp = req.body(body).send().await.map_err(|e| {
        format!(
            "push to metrics endpoint failed: {}",
            metrics_push_error(&e.without_url(), &url, &user, &pass)
        )
    })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("metrics push returned HTTP {}", status.as_u16()));
    }
    Ok(())
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                decoded.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn redact_urls(message: &str) -> String {
    let mut result = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(pos) = rest.find("://") {
        let before = &rest[..pos];
        let start = before
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            .last()
            .map(|(i, _)| i)
            .unwrap_or(pos);
        result.push_str(&rest[..start]);
        result.push_str("[redacted]");
        let after = &rest[pos + 3..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '>' | '"' | '\''))
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    result.push_str(rest);
    result
}

/// Report the error chain without exposing the metrics URL or credentials.
fn metrics_push_error(error: &dyn std::error::Error, url: &str, user: &str, pass: &str) -> String {
    let mut parts = vec![error.to_string()];
    let mut source = error.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !text.is_empty() && !parts.last().is_some_and(|last| last.ends_with(&text)) {
            parts.push(text);
        }
        source = cause.source();
    }

    let mut secrets: Vec<String> = Vec::new();
    let mut add = |value: &str| {
        if !value.is_empty() {
            secrets.push(value.to_string());
            let decoded = percent_decode(value);
            if !decoded.is_empty() {
                secrets.push(decoded);
            }
        }
    };
    add(url);
    add(user);
    add(pass);
    if !user.is_empty() || !pass.is_empty() {
        add(&base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")));
    }
    if let Ok(parsed) = reqwest::Url::parse(url) {
        add(parsed.as_str());
        add(parsed.username());
        if let Some(password) = parsed.password() {
            add(password);
        }
        if let Some(host) = parsed.host_str() {
            add(host);
        }
        if let Some(query) = parsed.query() {
            add(query);
            for pair in query.split('&') {
                if let Some((_, value)) = pair.split_once('=') {
                    add(value);
                }
            }
        }
        for (_, value) in parsed.query_pairs() {
            add(&value);
        }
        if let Some(fragment) = parsed.fragment() {
            add(fragment);
        }
    }

    let message = redact_urls(&parts.join(": "));
    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();

    let mut redacted = String::with_capacity(message.len());
    let mut offset = 0;
    while offset < message.len() {
        let remaining = &message[offset..];
        if let Some(secret) = secrets.iter().find(|s| remaining.starts_with(s.as_str())) {
            redacted.push_str("[redacted]");
            offset += secret.len();
        } else if let Some(c) = remaining.chars().next() {
            redacted.push(if c.is_control() { ' ' } else { c });
            offset += c.len_utf8();
        }
    }
    redacted
}

fn classify_runner_pool(name: &str, labels: &[String]) -> &'static str {
    if name.starts_with("eph-")
        || labels
            .iter()
            .any(|l| l == "tachyk-ephemeral" || l == "tachyk-ephemeral-light")
    {
        "ephemeral"
    } else if name.starts_with("hetzner-") {
        "persistent"
    } else {
        "other"
    }
}

fn classify_runner_arch(labels: &[String]) -> &'static str {
    if labels.iter().any(|l| l.eq_ignore_ascii_case("arm64")) {
        "arm64"
    } else {
        "x86_64"
    }
}

async fn collect_runner_load_once(
    gh_client: &reqwest::Client,
    vm_client: &reqwest::Client,
    gh_token: &str,
    hcloud_token: &str,
) -> Result<usize, String> {
    let ts_ms = now_ms();
    let now_s = ts_ms / 1000;
    let mut lines: Vec<String> = Vec::new();

    // 1. GitHub org runners
    let mut page = 1;
    let mut pool_counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for pool in ["persistent", "ephemeral"] {
        for state in ["total", "online", "busy", "idle", "offline"] {
            pool_counts.insert((pool, state), 0);
        }
    }

    loop {
        let url =
            format!("https://api.github.com/orgs/{ORG}/actions/runners?per_page=100&page={page}");
        let data = gh_get_json(gh_client, gh_token, &url).await?;
        let runners = data
            .get("runners")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if runners.is_empty() {
            break;
        }
        for r in &runners {
            let name = r.get("name").and_then(Value::as_str).unwrap_or("unknown");
            let online = r.get("status").and_then(Value::as_str) == Some("online");
            let busy = r.get("busy").and_then(Value::as_bool).unwrap_or(false);
            let labels: Vec<String> = r
                .get("labels")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.get("name").and_then(Value::as_str).map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let pool = classify_runner_pool(name, &labels);
            let arch = classify_runner_arch(&labels);

            *pool_counts.entry((pool, "total")).or_insert(0) += 1;
            if online {
                *pool_counts.entry((pool, "online")).or_insert(0) += 1;
                if busy {
                    *pool_counts.entry((pool, "busy")).or_insert(0) += 1;
                } else {
                    *pool_counts.entry((pool, "idle")).or_insert(0) += 1;
                }
            } else {
                *pool_counts.entry((pool, "offline")).or_insert(0) += 1;
            }

            // Emit per-runner gauges for persistent runners and currently online ephemeral runners
            if pool == "persistent" || online {
                lines.push(fmt_metric(
                    "tachyk_ci_runner_online",
                    &[("runner", name), ("pool", pool), ("arch", arch)],
                    if online { 1.0 } else { 0.0 },
                    Some(ts_ms),
                ));
                lines.push(fmt_metric(
                    "tachyk_ci_runner_busy",
                    &[("runner", name), ("pool", pool), ("arch", arch)],
                    if busy { 1.0 } else { 0.0 },
                    Some(ts_ms),
                ));
            }
        }
        if runners.len() < 100 {
            break;
        }
        page += 1;
    }

    for ((pool, state), count) in &pool_counts {
        lines.push(fmt_metric(
            "tachyk_ci_runners_total",
            &[("pool", pool), ("state", state)],
            *count as f64,
            Some(ts_ms),
        ));
    }

    // 2. Queued & in-progress workflow runs and jobs across tracked repos
    for repo in TRACKED_REPOS {
        let mut queued_runs = 0usize;
        let mut in_prog_runs = 0usize;
        let mut queued_jobs = 0usize;
        let mut in_prog_jobs = 0usize;
        let mut max_queue_wait_s = 0.0_f64;
        let mut started_waits: Vec<f64> = Vec::new();

        for (status, is_queued) in [("queued", true), ("in_progress", false)] {
            let url = format!(
                "https://api.github.com/repos/{ORG}/{repo}/actions/runs?status={status}&per_page=30"
            );
            let Ok(data) = gh_get_json(gh_client, gh_token, &url).await else {
                continue;
            };
            let total_count = data.get("total_count").and_then(Value::as_u64).unwrap_or(0) as usize;
            if is_queued {
                queued_runs = total_count;
            } else {
                in_prog_runs = total_count;
            }
            if let Some(runs) = data.get("workflow_runs").and_then(Value::as_array) {
                for run in runs.iter().take(15) {
                    if let Some(created) = run
                        .get("created_at")
                        .and_then(Value::as_str)
                        .and_then(parse_iso8601_secs)
                    {
                        if is_queued {
                            let wait = (now_s - created).max(0) as f64;
                            if wait > max_queue_wait_s {
                                max_queue_wait_s = wait;
                            }
                        } else if let Some(started) = run
                            .get("run_started_at")
                            .and_then(Value::as_str)
                            .and_then(parse_iso8601_secs)
                        {
                            started_waits.push((started - created).max(0) as f64);
                        }
                    }

                    // For primary repo, inspect jobs of active runs to get exact job queue counts
                    if *repo == "tachyk"
                        && let Some(run_id) = run.get("id").and_then(Value::as_u64)
                    {
                        let jurl = format!(
                            "https://api.github.com/repos/{ORG}/{repo}/actions/runs/{run_id}/jobs?per_page=100"
                        );
                        if let Ok(jdata) = gh_get_json(gh_client, gh_token, &jurl).await
                            && let Some(jobs) = jdata.get("jobs").and_then(Value::as_array)
                        {
                            for j in jobs {
                                match j.get("status").and_then(Value::as_str) {
                                    Some("queued" | "waiting") => {
                                        queued_jobs += 1;
                                        if let Some(c) = j
                                            .get("created_at")
                                            .and_then(Value::as_str)
                                            .and_then(parse_iso8601_secs)
                                        {
                                            let w = (now_s - c).max(0) as f64;
                                            if w > max_queue_wait_s {
                                                max_queue_wait_s = w;
                                            }
                                        }
                                    }
                                    Some("in_progress") => {
                                        in_prog_jobs += 1;
                                        if let (Some(c), Some(s)) = (
                                            j.get("created_at")
                                                .and_then(Value::as_str)
                                                .and_then(parse_iso8601_secs),
                                            j.get("started_at")
                                                .and_then(Value::as_str)
                                                .and_then(parse_iso8601_secs),
                                        ) {
                                            started_waits.push((s - c).max(0) as f64);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }

        lines.push(fmt_metric(
            "tachyk_ci_runs_queued",
            &[("repo", repo)],
            queued_runs as f64,
            Some(ts_ms),
        ));
        lines.push(fmt_metric(
            "tachyk_ci_runs_in_progress",
            &[("repo", repo)],
            in_prog_runs as f64,
            Some(ts_ms),
        ));
        if *repo == "tachyk" {
            lines.push(fmt_metric(
                "tachyk_ci_jobs_queued",
                &[("repo", repo)],
                queued_jobs as f64,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_ci_jobs_in_progress",
                &[("repo", repo)],
                in_prog_jobs as f64,
                Some(ts_ms),
            ));
        }
        lines.push(fmt_metric(
            "tachyk_ci_queue_wait_seconds_max",
            &[("repo", repo)],
            max_queue_wait_s,
            Some(ts_ms),
        ));
        let avg_wait = if started_waits.is_empty() {
            0.0
        } else {
            started_waits.iter().sum::<f64>() / started_waits.len() as f64
        };
        lines.push(fmt_metric(
            "tachyk_ci_queue_wait_seconds_avg",
            &[("repo", repo)],
            avg_wait,
            Some(ts_ms),
        ));
    }

    // 3. Hetzner Cloud servers & host metrics (read-only API; nothing installed on shared hosts)
    if !hcloud_token.is_empty() {
        let mut eph_x86 = 0usize;
        let mut eph_arm = 0usize;
        let mut pers_x86 = 0usize;
        let mut pers_arm = 0usize;

        if let Ok(sdata) = hcloud_get_json(
            gh_client,
            hcloud_token,
            "https://api.hetzner.cloud/v1/servers?per_page=50",
        )
        .await
        {
            let mut servers = sdata
                .get("servers")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            // Follow pagination so the shared-core budget counts every server.
            let mut next_page = sdata
                .pointer("/meta/pagination/next_page")
                .and_then(Value::as_u64);
            let mut pages = 1;
            while let Some(page) = next_page {
                if pages >= 20 {
                    break;
                }
                pages += 1;
                let url = format!("https://api.hetzner.cloud/v1/servers?per_page=50&page={page}");
                match hcloud_get_json(gh_client, hcloud_token, &url).await {
                    Ok(more) => {
                        if let Some(list) = more.get("servers").and_then(Value::as_array) {
                            servers.extend(list.iter().cloned());
                        }
                        next_page = more
                            .pointer("/meta/pagination/next_page")
                            .and_then(Value::as_u64);
                    }
                    Err(_) => break,
                }
            }
            let mut shared_cores: BTreeMap<&str, u64> = BTreeMap::new();
            let start_iso = format_iso8601_utc(now_s - 300);
            let end_iso = format_iso8601_utc(now_s);

            for srv in &servers {
                let name = srv.get("name").and_then(Value::as_str).unwrap_or("");
                let id = srv.get("id").and_then(Value::as_u64).unwrap_or(0);
                let arch = srv
                    .pointer("/server_type/architecture")
                    .and_then(Value::as_str)
                    .unwrap_or("x86");
                let arch_norm = if arch == "arm" { "arm64" } else { "x86_64" };
                let stype = srv
                    .pointer("/server_type/name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let role = srv
                    .pointer("/labels/role")
                    .and_then(Value::as_str)
                    .unwrap_or("");

                let is_eph = name.starts_with("eph-") || role == "tachyk-ephemeral-runner";
                let is_pers = name.starts_with("hetzner-") || role == "tachyk-persistent-runner";

                let cpu_type = srv
                    .pointer("/server_type/cpu_type")
                    .and_then(Value::as_str)
                    .unwrap_or("shared");
                if cpu_type == "shared" {
                    let cores = srv
                        .pointer("/server_type/cores")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let group = if is_eph {
                        "ephemeral"
                    } else if is_pers {
                        "persistent"
                    } else {
                        "other"
                    };
                    *shared_cores.entry(group).or_insert(0) += cores;
                }

                if is_eph {
                    if arch_norm == "arm64" {
                        eph_arm += 1;
                    } else {
                        eph_x86 += 1;
                    }
                } else if is_pers {
                    if arch_norm == "arm64" {
                        pers_arm += 1;
                    } else {
                        pers_x86 += 1;
                    }
                }

                // Fetch Hetzner Cloud API CPU, disk, and network metrics for persistent runners
                // (and tachyk-obs / tachyk-metrics for completeness)
                if is_pers || name == "tachyk-obs" || name == "tachyk-metrics" {
                    let murl = format!(
                        "https://api.hetzner.cloud/v1/servers/{id}/metrics?type=cpu,disk,network&start={start_iso}&end={end_iso}&step=60"
                    );
                    if let Ok(mdata) = hcloud_get_json(gh_client, hcloud_token, &murl).await
                        && let Some(ts_obj) = mdata
                            .pointer("/metrics/time_series")
                            .and_then(Value::as_object)
                    {
                        let mut emit_last = |series_key: &str, metric_name: &str| {
                            if let Some(val) = ts_obj
                                .get(series_key)
                                .and_then(|v| v.get("values"))
                                .and_then(Value::as_array)
                                .and_then(|arr| arr.last())
                                .and_then(|pair| pair.get(1))
                                .and_then(Value::as_str)
                                .and_then(|s| s.parse::<f64>().ok())
                            {
                                lines.push(fmt_metric(
                                    metric_name,
                                    &[
                                        ("runner", name),
                                        ("server_type", stype),
                                        ("arch", arch_norm),
                                    ],
                                    val,
                                    Some(ts_ms),
                                ));
                            }
                        };
                        emit_last("cpu", "tachyk_runner_host_cpu_percent");
                        emit_last(
                            "disk.0.bandwidth.read",
                            "tachyk_runner_host_disk_read_bytes_per_sec",
                        );
                        emit_last(
                            "disk.0.bandwidth.write",
                            "tachyk_runner_host_disk_write_bytes_per_sec",
                        );
                        emit_last("disk.0.iops.read", "tachyk_runner_host_disk_read_iops");
                        emit_last("disk.0.iops.write", "tachyk_runner_host_disk_write_iops");
                        emit_last(
                            "network.0.bandwidth.in",
                            "tachyk_runner_host_net_in_bytes_per_sec",
                        );
                        emit_last(
                            "network.0.bandwidth.out",
                            "tachyk_runner_host_net_out_bytes_per_sec",
                        );
                        emit_last("network.0.pps.in", "tachyk_runner_host_net_in_pps");
                        emit_last("network.0.pps.out", "tachyk_runner_host_net_out_pps");
                    }
                }
            }

            lines.push(fmt_metric(
                "tachyk_ci_ephemeral_vms",
                &[("arch", "x86_64")],
                eph_x86 as f64,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_ci_ephemeral_vms",
                &[("arch", "arm64")],
                eph_arm as f64,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_ci_persistent_vms",
                &[("arch", "x86_64")],
                pers_x86 as f64,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_ci_persistent_vms",
                &[("arch", "arm64")],
                pers_arm as f64,
                Some(ts_ms),
            ));
            // Hetzner project shared-core budget (limit raised to 240 on 2026-12-31).
            for group in ["ephemeral", "persistent", "other"] {
                lines.push(fmt_metric(
                    "tachyk_hetzner_shared_cores",
                    &[("group", group)],
                    *shared_cores.get(group).unwrap_or(&0) as f64,
                    Some(ts_ms),
                ));
            }
            lines.push(fmt_metric(
                "tachyk_hetzner_shared_cores_limit",
                &[],
                HETZNER_SHARED_CORE_LIMIT as f64,
                Some(ts_ms),
            ));
        }
    }

    lines.push(fmt_metric(
        "tachyk_dev_metrics_collector_up",
        &[("collector", "runner_load")],
        1.0,
        Some(ts_ms),
    ));

    push_metrics(vm_client, &lines).await?;
    Ok(lines.len())
}

async fn run_runner_load(args: &[String]) -> bool {
    let mut daemon = false;
    let mut interval_secs: u64 = 30;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--daemon" => daemon = true,
            "--interval-secs" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                    interval_secs = v.max(10);
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let gh_token = configured_github_token();
    let hcloud_token = env::var("HCLOUD_TOKEN").unwrap_or_default();
    let ca_pem = match load_ca_cert_pem() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dev-metrics: {e}");
            return false;
        }
    };
    let gh_client = match build_http_client(None) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dev-metrics: {e}");
            return false;
        }
    };
    let vm_client = match build_http_client(ca_pem.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dev-metrics: {e}");
            return false;
        }
    };

    loop {
        match collect_runner_load_once(&gh_client, &vm_client, &gh_token, &hcloud_token).await {
            Ok(n) => println!("runner-load: pushed {n} metric samples"),
            Err(e) => {
                eprintln!("runner-load: error: {e}");
                if !daemon {
                    return false;
                }
            }
        }
        if !daemon {
            return true;
        }
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
    }
}

#[derive(Debug, PartialEq)]
struct CollectOptions {
    backfill_days: i64,
    root: Option<PathBuf>,
    engineering_only: bool,
}

fn parse_collect_options(args: &[String]) -> Result<CollectOptions, String> {
    let mut opts = CollectOptions {
        backfill_days: 30,
        root: None,
        engineering_only: false,
    };
    let strict = args
        .iter()
        .any(|a| a == "--engineering-only" || a == "--root");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--backfill-days" => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(v) = v.parse::<i64>()
                {
                    opts.backfill_days = v.clamp(1, 90);
                    i += 1;
                } else if strict {
                    return Err("--backfill-days requires a number".into());
                }
            }
            "--root" => {
                let Some(v) = args.get(i + 1).filter(|v| !v.is_empty()) else {
                    return Err("--root requires a directory".into());
                };
                opts.root = Some(PathBuf::from(v));
                i += 1;
            }
            "--engineering-only" => opts.engineering_only = true,
            other if strict => return Err(format!("unknown collect argument: {other}")),
            _ => {}
        }
        i += 1;
    }
    if opts.engineering_only {
        let Some(root) = opts.root.as_ref() else {
            return Err("--engineering-only requires --root".into());
        };
        for required in [
            "Cargo.lock",
            "crates",
            "xtask",
            "security/cve-coverage",
            "docs/conformance-history.json",
        ] {
            if !root.join(required).exists() {
                return Err(format!("repository checkout is missing {required}"));
            }
        }
    }
    Ok(opts)
}

async fn run_collect(root: &Path, args: &[String]) -> bool {
    let opts = match parse_collect_options(args) {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("dev-metrics: {e}");
            return false;
        }
    };
    let root = opts.root.as_deref().unwrap_or(root);
    let backfill_days = opts.backfill_days;
    let engineering_only = opts.engineering_only;
    let gh_token = configured_github_token();
    let hcloud_token = env::var("HCLOUD_TOKEN").unwrap_or_default();
    let ca_pem = match load_ca_cert_pem() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dev-metrics: {e}");
            return false;
        }
    };
    let gh_client = match build_http_client(None) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dev-metrics: {e}");
            return false;
        }
    };
    let vm_client = match build_http_client(ca_pem.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dev-metrics: {e}");
            return false;
        }
    };

    // The independent timer must not report success when GitHub access has failed.
    if engineering_only {
        if gh_token.trim().is_empty() {
            eprintln!("dev-metrics: a GitHub token is required for --engineering-only");
            return false;
        }
        let probe = format!("https://api.github.com/repos/{ORG}/tachyk/actions/runs?per_page=100");
        if let Err(e) = gh_get_json(&gh_client, &gh_token, &probe).await {
            eprintln!("dev-metrics: GitHub preflight failed: {e}");
            return false;
        }
    }

    // The server timer collects only data not already gathered by the other timers.
    if !engineering_only
        && let Err(e) =
            collect_runner_load_once(&gh_client, &vm_client, &gh_token, &hcloud_token).await
    {
        eprintln!("dev-metrics: runner-load warning: {e}");
    }

    let ts_ms = now_ms();
    let now_s = ts_ms / 1000;
    let cutoff_s = now_s - backfill_days * 86_400;
    let mut lines: Vec<String> = Vec::new();

    // A. CI history & runner-class minutes across tracked repos
    for repo in TRACKED_REPOS {
        let mut concl_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        let mut rerun_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut mins_self_hosted = 0.0_f64;
        let mut mins_gh_macos = 0.0_f64;
        let mut mins_gh_other = 0.0_f64;

        let max_pages = if *repo == "tachyk" { 5 } else { 2 };
        for page in 1..=max_pages {
            let url = format!(
                "https://api.github.com/repos/{ORG}/{repo}/actions/runs?per_page=100&page={page}"
            );
            let Ok(data) = gh_get_json(&gh_client, &gh_token, &url).await else {
                break;
            };
            let runs = data
                .get("workflow_runs")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if runs.is_empty() {
                break;
            }
            let mut hit_old = false;
            for r in &runs {
                let created = r
                    .get("created_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_secs)
                    .unwrap_or(0);
                if created < cutoff_s {
                    hit_old = true;
                    continue;
                }
                let wf = r
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let concl = r
                    .get("conclusion")
                    .and_then(Value::as_str)
                    .unwrap_or("in_progress")
                    .to_string();
                *concl_counts.entry((wf.clone(), concl.clone())).or_insert(0) += 1;

                let attempt = r.get("run_attempt").and_then(Value::as_u64).unwrap_or(1);
                if attempt > 1 {
                    *rerun_counts.entry(wf.clone()).or_insert(0) += 1;
                }

                let started = r
                    .get("run_started_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_secs);
                let updated = r
                    .get("updated_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_secs);

                if let Some(st) = started {
                    let q_wait = (st - created).max(0) as f64;
                    lines.push(fmt_metric(
                        "tachyk_ci_run_queue_seconds",
                        &[("repo", repo), ("workflow", &wf)],
                        q_wait,
                        Some(st * 1000),
                    ));
                    if let Some(up) = updated
                        && concl != "in_progress"
                    {
                        let dur = (up - st).max(0) as f64;
                        lines.push(fmt_metric(
                            "tachyk_ci_run_duration_seconds",
                            &[("repo", repo), ("workflow", &wf), ("conclusion", &concl)],
                            dur,
                            Some(up * 1000),
                        ));
                    }
                }
            }
            if hit_old || runs.len() < 100 {
                break;
            }
        }

        // Sample recent completed runs' jobs on primary repo for runner-class minutes
        if *repo == "tachyk" {
            let url = format!(
                "https://api.github.com/repos/{ORG}/{repo}/actions/runs?status=completed&per_page=30"
            );
            if let Ok(data) = gh_get_json(&gh_client, &gh_token, &url).await
                && let Some(runs) = data.get("workflow_runs").and_then(Value::as_array)
            {
                for r in runs.iter().take(25) {
                    if let Some(run_id) = r.get("id").and_then(Value::as_u64) {
                        let jurl = format!(
                            "https://api.github.com/repos/{ORG}/{repo}/actions/runs/{run_id}/jobs?per_page=100"
                        );
                        if let Ok(jdata) = gh_get_json(&gh_client, &gh_token, &jurl).await
                            && let Some(jobs) = jdata.get("jobs").and_then(Value::as_array)
                        {
                            for j in jobs {
                                let s = j
                                    .get("started_at")
                                    .and_then(Value::as_str)
                                    .and_then(parse_iso8601_secs);
                                let c = j
                                    .get("completed_at")
                                    .and_then(Value::as_str)
                                    .and_then(parse_iso8601_secs);
                                let Some((st, co)) = s.zip(c) else {
                                    continue;
                                };
                                let mins = (co - st).max(0) as f64 / 60.0;
                                let rname =
                                    j.get("runner_name").and_then(Value::as_str).unwrap_or("");
                                let labels: Vec<String> = j
                                    .get("labels")
                                    .and_then(Value::as_array)
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(Value::as_str)
                                            .map(String::from)
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                let is_self_hosted = rname.starts_with("hetzner-")
                                    || rname.starts_with("eph-")
                                    || labels.iter().any(|l| l == "self-hosted");
                                let is_macos = labels
                                    .iter()
                                    .any(|l| l.to_ascii_lowercase().contains("macos"));
                                if is_self_hosted {
                                    mins_self_hosted += mins;
                                } else if is_macos {
                                    mins_gh_macos += mins;
                                } else {
                                    mins_gh_other += mins;
                                }
                            }
                        }
                    }
                }
            }
            lines.push(fmt_metric(
                "tachyk_ci_runner_minutes",
                &[("repo", repo), ("runner_class", "self_hosted")],
                mins_self_hosted,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_ci_runner_minutes",
                &[("repo", repo), ("runner_class", "github_hosted_macos")],
                mins_gh_macos,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_ci_runner_minutes",
                &[("repo", repo), ("runner_class", "github_hosted_other")],
                mins_gh_other,
                Some(ts_ms),
            ));
        }

        for ((wf, concl), cnt) in &concl_counts {
            lines.push(fmt_metric(
                "tachyk_ci_runs_window_total",
                &[("repo", repo), ("workflow", wf), ("conclusion", concl)],
                *cnt as f64,
                Some(ts_ms),
            ));
        }
        for (wf, cnt) in &rerun_counts {
            lines.push(fmt_metric(
                "tachyk_ci_run_reruns_window_total",
                &[("repo", repo), ("workflow", wf)],
                *cnt as f64,
                Some(ts_ms),
            ));
        }
    }

    // B. Code & PRs metrics across tracked repos
    for repo in TRACKED_REPOS {
        // Open PRs
        let open_url =
            format!("https://api.github.com/repos/{ORG}/{repo}/pulls?state=open&per_page=100");
        if let Ok(Value::Array(prs)) = gh_get_json(&gh_client, &gh_token, &open_url).await {
            lines.push(fmt_metric(
                "tachyk_code_prs_open",
                &[("repo", repo)],
                prs.len() as f64,
                Some(ts_ms),
            ));
        }

        // Closed/merged PRs + lead time + daily merged counts
        let mut merged_per_day: BTreeMap<i64, usize> = BTreeMap::new();
        let max_pr_pages = if *repo == "tachyk" { 3 } else { 1 };
        for page in 1..=max_pr_pages {
            let url = format!(
                "https://api.github.com/repos/{ORG}/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100&page={page}"
            );
            let Ok(Value::Array(prs)) = gh_get_json(&gh_client, &gh_token, &url).await else {
                break;
            };
            if prs.is_empty() {
                break;
            }
            for pr in &prs {
                let Some(merged_at) = pr
                    .get("merged_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_secs)
                else {
                    continue;
                };
                if merged_at < cutoff_s {
                    continue;
                }
                let day_ts = (merged_at / 86_400) * 86_400;
                *merged_per_day.entry(day_ts).or_insert(0) += 1;

                if let Some(created_at) = pr
                    .get("created_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_secs)
                {
                    let lead = (merged_at - created_at).max(0) as f64;
                    lines.push(fmt_metric(
                        "tachyk_code_pr_lead_time_seconds",
                        &[("repo", repo)],
                        lead,
                        Some(merged_at * 1000),
                    ));
                }
            }
            if prs.len() < 100 {
                break;
            }
        }
        for (day_ts, cnt) in &merged_per_day {
            lines.push(fmt_metric(
                "tachyk_code_prs_merged_daily",
                &[("repo", repo)],
                *cnt as f64,
                Some((day_ts + 43_200) * 1000),
            ));
        }

        // Commits per day (since cutoff)
        let since_iso = format_iso8601_utc(cutoff_s);
        let mut commits_per_day: BTreeMap<i64, usize> = BTreeMap::new();
        let max_c_pages = if *repo == "tachyk" { 5 } else { 2 };
        for page in 1..=max_c_pages {
            let url = format!(
                "https://api.github.com/repos/{ORG}/{repo}/commits?since={since_iso}&per_page=100&page={page}"
            );
            let Ok(Value::Array(commits)) = gh_get_json(&gh_client, &gh_token, &url).await else {
                break;
            };
            if commits.is_empty() {
                break;
            }
            for c in &commits {
                if let Some(dt) = c
                    .pointer("/commit/committer/date")
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_secs)
                {
                    let day_ts = (dt / 86_400) * 86_400;
                    *commits_per_day.entry(day_ts).or_insert(0) += 1;
                }
            }
            if commits.len() < 100 {
                break;
            }
        }
        for (day_ts, cnt) in &commits_per_day {
            lines.push(fmt_metric(
                "tachyk_code_commits_daily",
                &[("repo", repo)],
                *cnt as f64,
                Some((day_ts + 43_200) * 1000),
            ));
        }
    }

    // Local repo metrics for tachyk/tachyk (LOC per crate, test count per crate, dependency count)
    collect_local_code_metrics(root, ts_ms, &mut lines);

    // C. Security alerts (code scanning, Dependabot, secret scanning)
    for repo in PUBLIC_REPOS {
        // Code scanning
        let mut cs_sev: HashMap<String, usize> = HashMap::new();
        for sev in ["critical", "high", "medium", "low", "warning", "note"] {
            cs_sev.insert(sev.to_string(), 0);
        }
        let cs_url = format!(
            "https://api.github.com/repos/{ORG}/{repo}/code-scanning/alerts?state=open&per_page=100"
        );
        if let Ok(Value::Array(alerts)) = gh_get_json(&gh_client, &gh_token, &cs_url).await {
            for a in &alerts {
                let sev = a
                    .pointer("/rule/security_severity_level")
                    .and_then(Value::as_str)
                    .or_else(|| a.pointer("/rule/severity").and_then(Value::as_str))
                    .unwrap_or("medium")
                    .to_ascii_lowercase();
                *cs_sev.entry(sev).or_insert(0) += 1;
            }
            for (sev, cnt) in &cs_sev {
                lines.push(fmt_metric(
                    "tachyk_security_code_scanning_alerts",
                    &[("repo", repo), ("severity", sev)],
                    *cnt as f64,
                    Some(ts_ms),
                ));
            }
        }

        // Dependabot alerts
        let mut dep_sev: HashMap<String, usize> = HashMap::new();
        for sev in ["critical", "high", "medium", "low"] {
            dep_sev.insert(sev.to_string(), 0);
        }
        let dep_url = format!(
            "https://api.github.com/repos/{ORG}/{repo}/dependabot/alerts?state=open&per_page=100"
        );
        if let Ok(Value::Array(alerts)) = gh_get_json(&gh_client, &gh_token, &dep_url).await {
            for a in &alerts {
                let sev = a
                    .pointer("/security_advisory/severity")
                    .and_then(Value::as_str)
                    .unwrap_or("medium")
                    .to_ascii_lowercase();
                *dep_sev.entry(sev).or_insert(0) += 1;
            }
            for (sev, cnt) in &dep_sev {
                lines.push(fmt_metric(
                    "tachyk_security_dependabot_alerts",
                    &[("repo", repo), ("severity", sev)],
                    *cnt as f64,
                    Some(ts_ms),
                ));
            }
        }

        // Secret scanning alerts
        let sec_url = format!(
            "https://api.github.com/repos/{ORG}/{repo}/secret-scanning/alerts?state=open&per_page=100"
        );
        if let Ok(Value::Array(alerts)) = gh_get_json(&gh_client, &gh_token, &sec_url).await {
            lines.push(fmt_metric(
                "tachyk_security_secret_scanning_alerts",
                &[("repo", repo)],
                alerts.len() as f64,
                Some(ts_ms),
            ));
        }
    }

    // OpenSSF Scorecard score
    if let Ok(sc) = gh_get_json(
        &gh_client,
        "",
        "https://api.securityscorecards.dev/projects/github.com/tachyk/tachyk",
    )
    .await
        && let Some(score) = sc.get("score").and_then(Value::as_f64)
    {
        lines.push(fmt_metric(
            "tachyk_security_scorecard_score",
            &[("repo", "tachyk")],
            score,
            Some(ts_ms),
        ));
    }

    // Local CVE coverage matrix (security/cve-coverage/*.json)
    collect_cve_matrix_metrics(root, ts_ms, &mut lines);

    if !engineering_only {
        // D0. Costs, external uptime, Playground/CRM HTTP metrics, and main-branch CI status
        let scw_key = env::var("SCW_SECRET_KEY").unwrap_or_default();
        let fly_token = env::var("FLY_API_TOKEN").unwrap_or_default();
        let cf_token = env::var("CLOUDFLARE_API_TOKEN").unwrap_or_default();
        ext::collect_costs(
            &gh_client,
            &gh_token,
            &hcloud_token,
            &scw_key,
            ts_ms,
            &mut lines,
        )
        .await;
        ext::collect_uptime_and_services(
            &gh_client, &gh_token, &fly_token, &cf_token, ts_ms, &mut lines,
        )
        .await;

        if !cf_token.is_empty() && !crm::collect(&gh_client, &cf_token, &mut lines).await {
            eprintln!("dev-metrics: warning: some CRM analytics datasets could not be collected");
        }
    }

    // D. Quality & Releases: conformance history + GitHub releases & binary sizes & signatures
    collect_conformance_metrics(root, &mut lines);
    collect_release_metrics(&gh_client, &gh_token, ts_ms, &mut lines).await;

    if engineering_only {
        for required in [
            "tachyk_ci_runs_window_total{",
            "tachyk_code_loc{",
            "tachyk_security_code_scanning_alerts{",
        ] {
            if !lines.iter().any(|l| l.starts_with(required)) {
                eprintln!(
                    "dev-metrics: required engineering metrics missing: {}",
                    required.trim_end_matches([' ', '{'])
                );
                return false;
            }
        }
    }

    lines.push(fmt_metric(
        "tachyk_dev_metrics_collector_up",
        &[("collector", "full")],
        1.0,
        Some(if engineering_only { now_ms() } else { ts_ms }),
    ));

    // Push in chunks of 1000 lines
    for chunk in lines.chunks(1000) {
        if let Err(e) = push_metrics(&vm_client, chunk).await {
            eprintln!("dev-metrics: push failed: {e}");
            return false;
        }
    }
    println!("dev-metrics: pushed {} metric samples", lines.len());
    true
}

fn collect_local_code_metrics(root: &Path, ts_ms: i64, lines: &mut Vec<String>) {
    let mut crate_dirs: Vec<(String, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(root.join("crates")) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
            {
                crate_dirs.push((name.to_string(), p));
            }
        }
    }
    let xtask_dir = root.join("xtask");
    if xtask_dir.is_dir() {
        crate_dirs.push(("xtask".to_string(), xtask_dir));
    }

    for (name, dir) in crate_dirs {
        let mut loc = 0usize;
        let mut tests = 0usize;
        walk_rs_files(&dir, &mut |content| {
            for line in content.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with("//") {
                    loc += 1;
                }
                if t == "#[test]" || t.starts_with("#[tokio::test") || t.starts_with("#[test]") {
                    tests += 1;
                }
            }
        });
        lines.push(fmt_metric(
            "tachyk_code_loc",
            &[("crate", &name)],
            loc as f64,
            Some(ts_ms),
        ));
        lines.push(fmt_metric(
            "tachyk_code_tests_count",
            &[("crate", &name)],
            tests as f64,
            Some(ts_ms),
        ));
    }

    // Dependency count from Cargo.lock
    if let Ok(lock) = fs::read_to_string(root.join("Cargo.lock")) {
        let dep_count = lock.lines().filter(|l| l.trim() == "[[package]]").count();
        lines.push(fmt_metric(
            "tachyk_code_dependencies_total",
            &[("repo", "tachyk")],
            dep_count as f64,
            Some(ts_ms),
        ));
    }
}

fn walk_rs_files(dir: &Path, f: &mut dyn FnMut(&str)) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            walk_rs_files(&p, f);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs")
            && let Ok(content) = fs::read_to_string(&p)
        {
            f(&content);
        }
    }
}

fn collect_cve_matrix_metrics(root: &Path, ts_ms: i64, lines: &mut Vec<String>) {
    let dir = root.join("security/cve-coverage");
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let mut totals_by_status: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if p.file_name().and_then(|n| n.to_str()) == Some("upstreams.json") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&content) else {
            continue;
        };
        let upstream = val
            .get("upstream")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
        if let Some(arr) = val.get("entries").and_then(Value::as_array) {
            for item in arr {
                let st = item
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                *by_status.entry(st.clone()).or_insert(0) += 1;
                *totals_by_status.entry(st).or_insert(0) += 1;
            }
        }
        for (st, cnt) in by_status {
            lines.push(fmt_metric(
                "tachyk_security_cve_coverage",
                &[("upstream", upstream), ("status", &st)],
                cnt as f64,
                Some(ts_ms),
            ));
        }
    }
    for (st, cnt) in totals_by_status {
        lines.push(fmt_metric(
            "tachyk_security_cve_coverage_total",
            &[("status", &st)],
            cnt as f64,
            Some(ts_ms),
        ));
    }
}

fn conformance_label(ver: &str) -> String {
    // Drop Markdown link syntax from development-build descriptions.
    let mut label = String::new();
    let mut rest = ver;
    while let Some(start) = rest.find('[') {
        let after = &rest[start + 1..];
        let Some(mid) = after.find("](") else { break };
        let Some(end) = after[mid + 2..].find(')') else {
            break;
        };
        label.push_str(&rest[..start]);
        label.push_str(&after[..mid]);
        rest = &after[mid + 2 + end + 1..];
    }
    label.push_str(rest);
    label.chars().take(64).collect()
}

fn collect_conformance_metrics(root: &Path, lines: &mut Vec<String>) {
    let path = root.join("docs/conformance-history.json");
    let Ok(content) = fs::read_to_string(&path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<Value>(&content) else {
        return;
    };
    let Some(runs) = val.get("runs").and_then(Value::as_array) else {
        return;
    };
    for run in runs {
        let ver = run
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let short_ver = conformance_label(ver);
        let date_str = run.get("date").and_then(Value::as_str).unwrap_or("");
        let ts_ms = parse_iso8601_secs(date_str)
            .map(|s| s * 1000)
            .unwrap_or_else(now_ms);
        for field in ["passed", "failed", "skipped", "total"] {
            if let Some(n) = run.get(field).and_then(Value::as_u64) {
                lines.push(fmt_metric(
                    "tachyk_conformance_tests",
                    &[("version", short_ver.as_str()), ("outcome", field)],
                    n as f64,
                    Some(ts_ms),
                ));
            }
        }
    }
}

fn is_release_signature(name: &str) -> bool {
    name.ends_with(".sig")
        || name.ends_with(".bundle")
        || name.ends_with(".sigstore.json")
        || name.contains("cosign")
}

async fn collect_release_metrics(
    client: &reqwest::Client,
    token: &str,
    ts_ms: i64,
    lines: &mut Vec<String>,
) {
    let url = format!("https://api.github.com/repos/{ORG}/tachyk/releases?per_page=30");
    let Ok(Value::Array(releases)) = gh_get_json(client, token, &url).await else {
        return;
    };
    lines.push(fmt_metric(
        "tachyk_releases_total",
        &[("repo", "tachyk")],
        releases.len() as f64,
        Some(ts_ms),
    ));

    for rel in &releases {
        let tag = rel
            .get("tag_name")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let pub_ms = rel
            .get("published_at")
            .and_then(Value::as_str)
            .and_then(parse_iso8601_secs)
            .map(|s| s * 1000)
            .unwrap_or(ts_ms);
        let assets = rel
            .get("assets")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let has_sig = assets.iter().any(|a| {
            let n = a.get("name").and_then(Value::as_str).unwrap_or("");
            is_release_signature(n)
        });
        lines.push(fmt_metric(
            "tachyk_release_signed",
            &[("tag", tag)],
            if has_sig { 1.0 } else { 0.0 },
            Some(pub_ms),
        ));
        for a in &assets {
            let name = a.get("name").and_then(Value::as_str).unwrap_or("");
            let size = a.get("size").and_then(Value::as_u64).unwrap_or(0);
            if name.contains("linux-x86_64") && name.ends_with(".tar.gz") {
                lines.push(fmt_metric(
                    "tachyk_release_binary_size_bytes",
                    &[("tag", tag), ("asset", name)],
                    size as f64,
                    Some(pub_ms),
                ));
            }
        }
    }
}

async fn run_provision_dashboards(root: &Path, args: &[String]) -> bool {
    let mut dir = root.join("deploy/observability/dashboards");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--dir"
            && let Some(p) = args.get(i + 1)
        {
            dir = PathBuf::from(p);
            i += 1;
        }
        i += 1;
    }

    let grafana_url = env::var("GRAFANA_URL")
        .unwrap_or_else(|_| "https://obs.tachyk.dev".to_string())
        .trim_end_matches('/')
        .to_string();
    let token = env::var("GRAFANA_TOKEN")
        .or_else(|_| env::var("GRAFANA_OBS_TOKEN"))
        .unwrap_or_default();
    if token.is_empty() {
        eprintln!("provision-dashboards: GRAFANA_TOKEN is required");
        return false;
    }

    let grafana_url = match grafana::validate_url(&grafana_url) {
        Ok(url) => url,
        Err(e) => {
            eprintln!("provision-dashboards: {e}");
            return false;
        }
    };
    let redact = grafana::Redactor::new(&grafana_url, &token);
    let client = match grafana::client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("provision-dashboards: {e}");
            return false;
        }
    };

    let folders = [
        ("tachyk-ci-runners", "CI & Runners"),
        ("tachyk-code-prs", "Code & PRs"),
        ("tachyk-security", "Security"),
        ("tachyk-quality-releases", "Quality & Releases"),
        ("tachyk-costs", "Costs"),
        ("tachyk-services-uptime", "Services & Uptime"),
        ("tachyk-crm", "CRM"),
    ];
    for (uid, title) in folders {
        let check = client
            .get(format!("{grafana_url}/api/folders/{uid}"))
            .bearer_auth(&token)
            .send()
            .await;
        let exists = check.is_ok_and(|r| r.status().is_success());
        if !exists {
            let res = client
                .post(format!("{grafana_url}/api/folders"))
                .bearer_auth(&token)
                .json(&json!({ "uid": uid, "title": title }))
                .send()
                .await;
            if let Err(e) = res {
                eprintln!(
                    "provision-dashboards: failed creating folder {}: {}",
                    redact.text(uid),
                    redact.error(e)
                );
                return false;
            }
        }
    }

    let Ok(entries) = fs::read_dir(&dir) else {
        eprintln!("provision-dashboards: cannot read {}", dir.display());
        return false;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    files.sort();

    for path in files {
        let Ok(raw) = fs::read_to_string(&path) else {
            eprintln!("provision-dashboards: cannot read {}", path.display());
            return false;
        };
        let Ok(mut payload) = serde_json::from_str::<Value>(&raw) else {
            eprintln!("provision-dashboards: invalid JSON in {}", path.display());
            return false;
        };
        // Support either wrapped { dashboard, folderUid, overwrite } or bare dashboard JSON
        let body = if payload.get("dashboard").is_some() {
            payload["overwrite"] = Value::Bool(true);
            payload
        } else {
            let folder_uid = payload
                .get("folderUid")
                .and_then(Value::as_str)
                .unwrap_or("tachyk-ci-runners")
                .to_string();
            json!({
                "dashboard": payload,
                "folderUid": folder_uid,
                "overwrite": true,
                "message": "Provisioned from tachyk/tachyk CI"
            })
        };

        let resp = match client
            .post(format!("{grafana_url}/api/dashboards/db"))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "provision-dashboards: POST failed for {}: {}",
                    path.display(),
                    redact.error(e)
                );
                return false;
            }
        };
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            eprintln!(
                "provision-dashboards: {} returned HTTP {}: {}",
                path.display(),
                status.as_u16(),
                redact.text(&text)
            );
            return false;
        }
        println!("provisioned: {} -> {}", path.display(), redact.text(&text));
    }
    true
}

async fn run_costs_uptime() -> bool {
    let ca_pem = match load_ca_cert_pem() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dev-metrics: {e}");
            return false;
        }
    };
    let Ok(http) = build_http_client(None) else {
        return false;
    };
    let Ok(vm) = build_http_client(ca_pem.as_deref()) else {
        return false;
    };
    match ext::run_costs_uptime_once(&http, &vm).await {
        Ok(n) => {
            println!("costs-uptime: pushed {n} metric samples");
            true
        }
        Err(e) => {
            eprintln!("costs-uptime: error: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_roundtrip() {
        let ts = parse_iso8601_secs("2026-12-31T01:02:03Z").expect("valid timestamp");
        assert_eq!(format_iso8601_utc(ts), "2026-12-31T01:02:03Z");
    }

    #[test]
    fn prometheus_line_escapes_labels() {
        let line = fmt_metric(
            "tachyk_test",
            &[("repo", "tachyk"), ("msg", "a\"b\nc")],
            42.0,
            Some(1_700_000_000_000),
        );
        assert_eq!(
            line,
            "tachyk_test{repo=\"tachyk\",msg=\"a\\\"b\\nc\"} 42 1700000000000"
        );
    }

    #[test]
    fn classify_pools() {
        assert_eq!(classify_runner_pool("hetzner-4", &[]), "persistent");
        assert_eq!(classify_runner_pool("eph-12345", &[]), "ephemeral");
        assert_eq!(
            classify_runner_pool("custom", &["tachyk-ephemeral".to_string()]),
            "ephemeral"
        );
    }

    #[derive(Debug)]
    struct ChainedError {
        message: &'static str,
        source: Option<Box<ChainedError>>,
    }

    impl std::fmt::Display for ChainedError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.message)
        }
    }

    impl std::error::Error for ChainedError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source
                .as_deref()
                .map(|e| e as &(dyn std::error::Error + 'static))
        }
    }

    #[test]
    fn detects_release_signatures_and_cleans_conformance_labels() {
        assert!(is_release_signature("SHA256SUMS.sigstore.json"));
        assert!(is_release_signature("tachyk.tar.gz.sig"));
        assert!(is_release_signature("tachyk.tar.gz.bundle"));
        assert!(!is_release_signature("SHA256SUMS"));
        assert!(!is_release_signature("tachyk.cdx.json"));
        assert_eq!(
            conformance_label("development build with fixes from [PR #80](https://example.org/80)"),
            "development build with fixes from PR #80"
        );
    }

    #[test]
    fn metrics_push_error_includes_sources_and_redacts_secrets() {
        let error = ChainedError {
            message: "error sending request for url (https://urluser:urlpass@metrics.example/api?token=querysecret)",
            source: Some(Box::new(ChainedError {
                message: "client error (Connect)",
                source: Some(Box::new(ChainedError {
                    message: "connection timed out for metrics.example: writer hunter2 p@ss querysecret",
                    source: None,
                })),
            })),
        };
        let message = metrics_push_error(
            &error,
            "https://urluser:urlpass@metrics.example/api?token=querysecret&extra=p%40ss",
            "writer",
            "hunter2",
        );
        assert!(message.starts_with("error sending request"));
        assert!(message.contains("client error (Connect): connection timed out"));
        for secret in [
            "urluser",
            "urlpass",
            "metrics.example",
            "querysecret",
            "writer",
            "hunter2",
            "p@ss",
            "https://",
        ] {
            assert!(
                !message.contains(secret),
                "error message exposed sensitive data"
            );
        }
    }

    #[test]
    fn metrics_push_error_reports_connection_failure_without_url() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind local listener");
        let addr = listener.local_addr().expect("listener address");
        drop(listener);
        let url = format!("http://localuser:localpass@{addr}/api?token=localtoken");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let error = rt.block_on(async {
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("client")
                .post(&url)
                .send()
                .await
                .expect_err("closed port must reject the connection")
        });
        let message = metrics_push_error(&error.without_url(), &url, "", "");
        assert!(message.starts_with("error sending request: "), "{message}");
        assert!(
            message.contains("client error") || message.contains("tcp connect error"),
            "{message}"
        );
        for secret in ["localuser", "localpass", "localtoken", "127.0.0.1"] {
            assert!(
                !message.contains(secret),
                "error message exposed sensitive data"
            );
        }
    }

    #[test]
    fn metrics_push_error_redacts_basic_auth() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("alice:swordfish");
        let error = std::io::Error::other(format!("proxy rejected Basic {encoded}\nnext line"));
        let message = metrics_push_error(&error, "not a url", "alice", "swordfish");
        assert!(!message.contains(&encoded));
        assert!(!message.contains('\n'));
        assert!(message.contains("[redacted]"));
    }

    #[test]
    fn collect_options_validate_independent_collection() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let default = parse_collect_options(&[]).unwrap();
        assert_eq!(default.backfill_days, 30);
        assert!(!default.engineering_only);
        assert!(default.root.is_none());

        let opts = parse_collect_options(&args(&[
            "--engineering-only",
            "--root",
            root.to_str().unwrap(),
            "--backfill-days",
            "7",
        ]))
        .unwrap();
        assert!(opts.engineering_only);
        assert_eq!(opts.backfill_days, 7);
        assert_eq!(opts.root.as_deref(), Some(root));

        assert!(parse_collect_options(&args(&["--engineering-only"])).is_err());
        assert!(parse_collect_options(&args(&["--root"])).is_err());
        assert!(
            parse_collect_options(&args(&[
                "--engineering-only",
                "--root",
                "/nonexistent-tachyk-checkout"
            ]))
            .is_err()
        );
        assert!(
            parse_collect_options(&args(&[
                "--engineering-only",
                "--root",
                root.to_str().unwrap(),
                "--unknown"
            ]))
            .is_err()
        );
    }

    #[test]
    fn metrics_workflow_runs_only_on_allowlisted_trusted_runners() {
        let workflow: Value =
            serde_saphyr::from_str(include_str!("../../.github/workflows/dev-metrics.yml"))
                .expect("valid development metrics workflow");
        let job = &workflow["jobs"]["collect-and-provision"];
        assert_eq!(
            job["runs-on"],
            json!([
                "self-hosted",
                "Linux",
                "X64",
                "hetzner",
                "tachyk",
                "tachyk-metrics-writer"
            ])
        );
        assert_eq!(job["environment"], "observability");
        let condition = job["if"].as_str().expect("job condition");
        assert!(condition.contains("github.ref == 'refs/heads/main'"));
        assert!(condition.contains("github.event.workflow_run.event != 'pull_request'"));
    }
}
