//! Extended engineering metrics: cloud/GitHub costs, external uptime, Playground/CRM HTTP metrics,
//! main-branch CI status, and Grafana alert-rule provisioning.

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::time::Instant;

use super::{fmt_metric, gh_get_json, hcloud_get_json, now_ms, parse_iso8601_secs, push_metrics};

const ORG: &str = "tachyk";
const SCW_ORG_ID: &str = "44eb3d84-8902-483c-89c4-72bdfceafe39";
const CF_TACHYK_COM_ZONE: &str = "74c47895ac03c86814ef8e20d08e783e";

/// Collect Hetzner derived costs, Scaleway billing consumption, GitHub org billing usage,
/// and optional CRM D1 expenses ledger totals.
pub(crate) async fn collect_costs(
    http: &reqwest::Client,
    gh_token: &str,
    hcloud_token: &str,
    scw_key: &str,
    ts_ms: i64,
    lines: &mut Vec<String>,
) {
    let now_s = ts_ms / 1000;

    // 1. Hetzner derived costs from /v1/pricing + /v1/servers
    if !hcloud_token.is_empty()
        && let Ok(pricing) =
            hcloud_get_json(http, hcloud_token, "https://api.hetzner.cloud/v1/pricing").await
        && let Ok(servers_val) = hcloud_get_json(
            http,
            hcloud_token,
            "https://api.hetzner.cloud/v1/servers?per_page=50",
        )
        .await
    {
        let vat_rate: f64 = pricing
            .pointer("/pricing/vat_rate")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(19.0);
        let vat_mult = 1.0 + vat_rate / 100.0;

        // Map (server_type, location) -> (hourly_gross_eur, monthly_gross_eur)
        let mut price_map: BTreeMap<(String, String), (f64, f64)> = BTreeMap::new();
        if let Some(stypes) = pricing
            .pointer("/pricing/server_types")
            .and_then(Value::as_array)
        {
            for st in stypes {
                let sname = st.get("name").and_then(Value::as_str).unwrap_or("");
                if let Some(prices) = st.get("prices").and_then(Value::as_array) {
                    for p in prices {
                        let loc = p.get("location").and_then(Value::as_str).unwrap_or("");
                        let h_net: f64 = p
                            .pointer("/price_hourly/net")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0.0);
                        let m_net: f64 = p
                            .pointer("/price_monthly/net")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0.0);
                        price_map.insert(
                            (sname.to_string(), loc.to_string()),
                            (h_net * vat_mult, m_net * vat_mult),
                        );
                    }
                }
            }
        }

        // Start of current UTC month (approximate via ISO formatting)
        let month_start_s = current_month_start_secs(now_s);
        let mut total_monthly_eur = 0.0_f64;
        let mut total_mtd_eur = 0.0_f64;
        let mut eph_hourly_by_type: BTreeMap<String, f64> = BTreeMap::new();

        if let Some(servers) = servers_val.get("servers").and_then(Value::as_array) {
            for srv in servers {
                let name = srv.get("name").and_then(Value::as_str).unwrap_or("unknown");
                let stype = srv
                    .pointer("/server_type/name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let loc = srv
                    .pointer("/datacenter/location/name")
                    .and_then(Value::as_str)
                    .unwrap_or("fsn1");
                let role = srv
                    .pointer("/labels/role")
                    .and_then(Value::as_str)
                    .unwrap_or("general");
                let created_s = srv
                    .get("created")
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_secs)
                    .unwrap_or(month_start_s);

                let (h_gross, m_gross) = price_map
                    .get(&(stype.to_string(), loc.to_string()))
                    .copied()
                    .unwrap_or((0.0, 0.0));

                let active_since = created_s.max(month_start_s);
                let hours_mtd = ((now_s - active_since).max(0) as f64) / 3600.0;
                let mtd_eur = (hours_mtd * h_gross).min(m_gross);

                let is_eph = name.starts_with("eph-") || role == "tachyk-ephemeral-runner";
                if is_eph {
                    *eph_hourly_by_type.entry(stype.to_string()).or_insert(0.0) += h_gross;
                } else {
                    total_monthly_eur += m_gross;
                    lines.push(fmt_metric(
                        "tachyk_cost_hetzner_server_monthly_eur",
                        &[
                            ("server", name),
                            ("server_type", stype),
                            ("location", loc),
                            ("role", role),
                        ],
                        m_gross,
                        Some(ts_ms),
                    ));
                    lines.push(fmt_metric(
                        "tachyk_cost_hetzner_server_mtd_eur",
                        &[
                            ("server", name),
                            ("server_type", stype),
                            ("location", loc),
                            ("role", role),
                        ],
                        mtd_eur,
                        Some(ts_ms),
                    ));
                }
                total_mtd_eur += mtd_eur;
            }
        }

        lines.push(fmt_metric(
            "tachyk_cost_hetzner_monthly_run_rate_eur",
            &[("currency", "EUR")],
            total_monthly_eur,
            Some(ts_ms),
        ));
        lines.push(fmt_metric(
            "tachyk_cost_hetzner_mtd_total_eur",
            &[("currency", "EUR")],
            total_mtd_eur,
            Some(ts_ms),
        ));
        for (stype, h_rate) in &eph_hourly_by_type {
            lines.push(fmt_metric(
                "tachyk_cost_hetzner_ephemeral_hourly_eur",
                &[("server_type", stype)],
                *h_rate,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_cost_hetzner_ephemeral_daily_est_eur",
                &[("server_type", stype)],
                *h_rate * 24.0,
                Some(ts_ms),
            ));
        }
        if eph_hourly_by_type.is_empty() {
            lines.push(fmt_metric(
                "tachyk_cost_hetzner_ephemeral_hourly_eur",
                &[("server_type", "cx33")],
                0.0,
                Some(ts_ms),
            ));
        }
    }

    // 2. Scaleway billing consumption API (read-only)
    if !scw_key.is_empty()
        && let Ok(hv) = HeaderValue::from_str(scw_key)
    {
        let org_id = env::var("SCW_ORGANIZATION_ID").unwrap_or_else(|_| SCW_ORG_ID.to_string());
        let url = format!(
            "https://api.scaleway.com/billing/v2beta1/consumptions?organization_id={org_id}&page_size=100"
        );
        if let Ok(resp) = http.get(&url).header("X-Auth-Token", hv).send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            let mut total_eur = 0.0_f64;
            let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
            if let Some(items) = val.get("consumptions").and_then(Value::as_array) {
                for item in items {
                    let cat = item
                        .get("category_name")
                        .and_then(Value::as_str)
                        .unwrap_or("Other")
                        .to_string();
                    let units = item
                        .pointer("/value/units")
                        .and_then(Value::as_i64)
                        .unwrap_or(0) as f64;
                    let nanos = item
                        .pointer("/value/nanos")
                        .and_then(Value::as_i64)
                        .unwrap_or(0) as f64;
                    let eur = units + nanos / 1e9;
                    total_eur += eur;
                    *by_cat.entry(cat).or_insert(0.0) += eur;
                }
            }
            lines.push(fmt_metric(
                "tachyk_cost_scaleway_total_eur",
                &[("currency", "EUR")],
                total_eur,
                Some(ts_ms),
            ));
            for (cat, eur) in by_cat {
                lines.push(fmt_metric(
                    "tachyk_cost_scaleway_category_eur",
                    &[("category", &cat)],
                    eur,
                    Some(ts_ms),
                ));
            }
        }
    }

    // 3. GitHub org billing usage API + seat count + leftover CodeQL default runs
    if !gh_token.is_empty() {
        let usage_url = format!("https://api.github.com/orgs/{ORG}/settings/billing/usage");
        if let Ok(val) = gh_get_json(http, gh_token, &usage_url).await
            && let Some(items) = val.get("usageItems").and_then(Value::as_array)
        {
            let mut qty_by_sku: BTreeMap<(String, String, String), f64> = BTreeMap::new();
            let mut gross_by_sku: BTreeMap<(String, String), f64> = BTreeMap::new();
            let mut net_by_sku: BTreeMap<(String, String), f64> = BTreeMap::new();

            for item in items {
                let prod = item
                    .get("product")
                    .and_then(Value::as_str)
                    .unwrap_or("other")
                    .to_string();
                let sku = item
                    .get("sku")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let unit = item
                    .get("unitType")
                    .and_then(Value::as_str)
                    .unwrap_or("units")
                    .to_string();
                let qty = item.get("quantity").and_then(Value::as_f64).unwrap_or(0.0);
                let gross = item
                    .get("grossAmount")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let net = item.get("netAmount").and_then(Value::as_f64).unwrap_or(0.0);

                *qty_by_sku
                    .entry((prod.clone(), sku.clone(), unit))
                    .or_insert(0.0) += qty;
                *gross_by_sku
                    .entry((prod.clone(), sku.clone()))
                    .or_insert(0.0) += gross;
                *net_by_sku.entry((prod, sku)).or_insert(0.0) += net;
            }

            let mut total_gross = 0.0_f64;
            let mut total_net = 0.0_f64;
            for ((prod, sku, unit), qty) in qty_by_sku {
                lines.push(fmt_metric(
                    "tachyk_cost_github_usage_quantity",
                    &[("product", &prod), ("sku", &sku), ("unit", &unit)],
                    qty,
                    Some(ts_ms),
                ));
            }
            for ((prod, sku), gross) in gross_by_sku {
                total_gross += gross;
                lines.push(fmt_metric(
                    "tachyk_cost_github_usage_gross_usd",
                    &[("product", &prod), ("sku", &sku)],
                    gross,
                    Some(ts_ms),
                ));
            }
            for ((prod, sku), net) in net_by_sku {
                total_net += net;
                lines.push(fmt_metric(
                    "tachyk_cost_github_usage_net_usd",
                    &[("product", &prod), ("sku", &sku)],
                    net,
                    Some(ts_ms),
                ));
            }
            lines.push(fmt_metric(
                "tachyk_cost_github_total_gross_usd",
                &[("currency", "USD")],
                total_gross,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_cost_github_total_net_usd",
                &[("currency", "USD")],
                total_net,
                Some(ts_ms),
            ));
        }

        // Org members count
        if let Ok(Value::Array(members)) = gh_get_json(
            http,
            gh_token,
            &format!("https://api.github.com/orgs/{ORG}/members?per_page=100"),
        )
        .await
        {
            lines.push(fmt_metric(
                "tachyk_cost_github_org_members_total",
                &[("org", ORG)],
                members.len() as f64,
                Some(ts_ms),
            ));
        }

        // Leftover "CodeQL - Code Quality" runs in last 7 days on tachyk/tachyk
        if let Ok(runs_val) = gh_get_json(
            http,
            gh_token,
            &format!("https://api.github.com/repos/{ORG}/tachyk/actions/runs?per_page=100"),
        )
        .await
            && let Some(runs) = runs_val.get("workflow_runs").and_then(Value::as_array)
        {
            let week_ago = now_s - 7 * 86_400;
            let codeql_default_cnt = runs
                .iter()
                .filter(|r| {
                    let name = r.get("name").and_then(Value::as_str).unwrap_or("");
                    let created = r
                        .get("created_at")
                        .and_then(Value::as_str)
                        .and_then(parse_iso8601_secs)
                        .unwrap_or(0);
                    created >= week_ago
                        && (name == "CodeQL" || name.contains("CodeQL - Code Quality"))
                })
                .count();
            lines.push(fmt_metric(
                "tachyk_cost_github_codeql_default_runs_7d",
                &[("repo", "tachyk")],
                codeql_default_cnt as f64,
                Some(ts_ms),
            ));
        }
    }
}

/// Collect external uptime checks, Playground (Fly.io) HTTP metrics, optional CRM (Cloudflare)
/// HTTP analytics, and main-branch CI red status for alerting.
pub(crate) async fn collect_uptime_and_services(
    http: &reqwest::Client,
    gh_token: &str,
    fly_token: &str,
    cf_token: &str,
    ts_ms: i64,
    lines: &mut Vec<String>,
) {
    // 1. External HTTP uptime checks
    let targets = [
        ("tachyk.dev", "https://tachyk.dev/"),
        ("tachyk.com", "https://tachyk.com/"),
        ("play.tachyk.dev", "https://play.tachyk.dev/"),
        ("crm.tachyk.com", "https://crm.tachyk.com/"),
        ("install.sh", "https://tachyk.dev/install.sh"),
    ];
    for (label, url) in targets {
        let t0 = Instant::now();
        let (up, code) = match http.get(url).send().await {
            Ok(resp) => {
                let c = resp.status().as_u16();
                (if (200..400).contains(&c) { 1.0 } else { 0.0 }, c as f64)
            }
            Err(_) => (0.0, 0.0),
        };
        let latency = t0.elapsed().as_secs_f64();
        lines.push(fmt_metric(
            "tachyk_uptime_up",
            &[("target", label), ("url", url)],
            up,
            Some(ts_ms),
        ));
        lines.push(fmt_metric(
            "tachyk_uptime_status_code",
            &[("target", label)],
            code,
            Some(ts_ms),
        ));
        lines.push(fmt_metric(
            "tachyk_uptime_latency_seconds",
            &[("target", label)],
            latency,
            Some(ts_ms),
        ));
    }

    // Latest GitHub release artifact + SHA256SUMS availability check
    if !gh_token.is_empty()
        && let Ok(rel) = gh_get_json(
            http,
            gh_token,
            &format!("https://api.github.com/repos/{ORG}/tachyk/releases/latest"),
        )
        .await
        && let Some(assets) = rel.get("assets").and_then(Value::as_array)
    {
        for (label, matcher) in [
            ("release-sha256sums", "SHA256SUMS"),
            ("release-linux-x86_64", "linux-x86_64.tar.gz"),
        ] {
            if let Some(url) = assets.iter().find_map(|a| {
                let name = a.get("name").and_then(Value::as_str)?;
                if name.ends_with(matcher) && !name.ends_with(".sig") && !name.ends_with(".pem") {
                    a.get("browser_download_url").and_then(Value::as_str)
                } else {
                    None
                }
            }) {
                let t0 = Instant::now();
                let (up, code) = match http.head(url).send().await {
                    Ok(resp) => {
                        let c = resp.status().as_u16();
                        (if (200..400).contains(&c) { 1.0 } else { 0.0 }, c as f64)
                    }
                    Err(_) => (0.0, 0.0),
                };
                lines.push(fmt_metric(
                    "tachyk_uptime_up",
                    &[("target", label), ("url", url)],
                    up,
                    Some(ts_ms),
                ));
                lines.push(fmt_metric(
                    "tachyk_uptime_status_code",
                    &[("target", label)],
                    code,
                    Some(ts_ms),
                ));
                lines.push(fmt_metric(
                    "tachyk_uptime_latency_seconds",
                    &[("target", label)],
                    t0.elapsed().as_secs_f64(),
                    Some(ts_ms),
                ));
            }
        }
    }

    // 2. Playground (Fly.io tachyk-play) HTTP responses from Fly Prometheus API
    if !fly_token.is_empty() {
        let mut headers = HeaderMap::new();
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static("tachyk-dev-metrics/1.0"),
        );
        let prom_auth = if fly_token.starts_with("FlyV1 ") || fly_token.starts_with("Bearer ") {
            fly_token.to_string()
        } else {
            format!("FlyV1 {fly_token}")
        };
        if let Ok(hv) = HeaderValue::from_str(&prom_auth) {
            headers.insert(AUTHORIZATION, hv);
            let q = r#"sum by (status) (increase(fly_edge_http_responses_count{app="tachyk-play"}[24h]))"#;
            if let Ok(resp) = http
                .get("https://api.fly.io/prometheus/personal/api/v1/query")
                .headers(headers)
                .query(&[("query", q)])
                .send()
                .await
                && resp.status().is_success()
                && let Ok(val) = resp.json::<Value>().await
                && let Some(results) = val.pointer("/data/result").and_then(Value::as_array)
            {
                let mut total = 0.0_f64;
                let mut err_5xx = 0.0_f64;
                let mut cnt_429 = 0.0_f64;
                let mut cnt_403 = 0.0_f64;
                for item in results {
                    let status = item
                        .pointer("/metric/status")
                        .and_then(Value::as_str)
                        .unwrap_or("0");
                    let count: f64 = item
                        .pointer("/value/1")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0.0);
                    total += count;
                    if status.starts_with('5') {
                        err_5xx += count;
                    } else if status == "429" {
                        cnt_429 += count;
                    } else if status == "403" {
                        cnt_403 += count;
                    }
                    lines.push(fmt_metric(
                        "tachyk_playground_http_requests_24h",
                        &[("status", status)],
                        count,
                        Some(ts_ms),
                    ));
                }
                lines.push(fmt_metric(
                    "tachyk_playground_http_total_24h",
                    &[("app", "tachyk-play")],
                    total,
                    Some(ts_ms),
                ));
                lines.push(fmt_metric(
                    "tachyk_playground_http_5xx_24h",
                    &[("app", "tachyk-play")],
                    err_5xx,
                    Some(ts_ms),
                ));
                lines.push(fmt_metric(
                    "tachyk_playground_http_429_24h",
                    &[("app", "tachyk-play")],
                    cnt_429,
                    Some(ts_ms),
                ));
                lines.push(fmt_metric(
                    "tachyk_playground_http_403_24h",
                    &[("app", "tachyk-play")],
                    cnt_403,
                    Some(ts_ms),
                ));
            }
        }

        // Fly machine count for tachyk-play
        let mach_auth = if fly_token.starts_with("FlyV1 ") || fly_token.starts_with("Bearer ") {
            fly_token.to_string()
        } else {
            format!("Bearer {fly_token}")
        };
        if let Ok(hv) = HeaderValue::from_str(&mach_auth)
            && let Ok(resp) = http
                .get("https://api.machines.dev/v1/apps/tachyk-play/machines")
                .header(AUTHORIZATION, hv)
                .send()
                .await
            && resp.status().is_success()
            && let Ok(Value::Array(machines)) = resp.json::<Value>().await
        {
            let started = machines
                .iter()
                .filter(|m| m.get("state").and_then(Value::as_str) == Some("started"))
                .count();
            lines.push(fmt_metric(
                "tachyk_playground_machines_running",
                &[("app", "tachyk-play")],
                started as f64,
                Some(ts_ms),
            ));
        }
    }

    // 3. Cloudflare HTTP analytics for tachyk.com / crm.tachyk.com (works when Zone Analytics Read is granted)
    if !cf_token.is_empty()
        && let Ok(hv) = HeaderValue::from_str(&format!("Bearer {cf_token}"))
    {
        let now_s = ts_ms / 1000;
        let since = super::format_iso8601_utc(now_s - 86_400);
        let until = super::format_iso8601_utc(now_s);
        let body = json!({
            "query": "query($zone: String!, $since: Time!, $until: Time!) { viewer { zones(filter: {zoneTag: $zone}) { httpRequests1hGroups(limit: 24, filter: {datetime_geq: $since, datetime_leq: $until}) { sum { requests responseStatusMap { edgeResponseStatus requests } } } } } }",
            "variables": { "zone": CF_TACHYK_COM_ZONE, "since": since, "until": until }
        });
        if let Ok(resp) = http
            .post("https://api.cloudflare.com/client/v4/graphql")
            .header(AUTHORIZATION, hv)
            .json(&body)
            .send()
            .await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
            && let Some(groups) = val
                .pointer("/data/viewer/zones/0/httpRequests1hGroups")
                .and_then(Value::as_array)
            && !groups.is_empty()
        {
            let mut total = 0.0_f64;
            let mut err_5xx = 0.0_f64;
            let mut cnt_429 = 0.0_f64;
            let mut cnt_403 = 0.0_f64;
            for g in groups {
                total += g
                    .pointer("/sum/requests")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as f64;
                if let Some(smap) = g
                    .pointer("/sum/responseStatusMap")
                    .and_then(Value::as_array)
                {
                    for s in smap {
                        let code = s
                            .get("edgeResponseStatus")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let reqs = s.get("requests").and_then(Value::as_u64).unwrap_or(0) as f64;
                        if (500..600).contains(&code) {
                            err_5xx += reqs;
                        } else if code == 429 {
                            cnt_429 += reqs;
                        } else if code == 403 {
                            cnt_403 += reqs;
                        }
                    }
                }
            }
            lines.push(fmt_metric(
                "tachyk_crm_http_total_24h",
                &[("zone", "tachyk.com")],
                total,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_crm_http_5xx_24h",
                &[("zone", "tachyk.com")],
                err_5xx,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_crm_http_429_24h",
                &[("zone", "tachyk.com")],
                cnt_429,
                Some(ts_ms),
            ));
            lines.push(fmt_metric(
                "tachyk_crm_http_403_24h",
                &[("zone", "tachyk.com")],
                cnt_403,
                Some(ts_ms),
            ));
        }
    }

    // 4. Main branch CI red status (for alerting)
    if !gh_token.is_empty()
        && let Ok(val) = gh_get_json(
            http,
            gh_token,
            &format!("https://api.github.com/repos/{ORG}/tachyk/actions/workflows/ci.yml/runs?branch=main&status=completed&per_page=1"),
        )
        .await
        && let Some(concl) = val
            .pointer("/workflow_runs/0/conclusion")
            .and_then(Value::as_str)
    {
        let red = if concl == "failure" || concl == "timed_out" {
            1.0
        } else {
            0.0
        };
        lines.push(fmt_metric(
            "tachyk_ci_main_red",
            &[("repo", "tachyk"), ("workflow", "CI")],
            red,
            Some(ts_ms),
        ));
    }
}

/// Provision Grafana Unified Alerting rules from a JSON array file.
pub(crate) async fn run_provision_alerts(root: &Path, args: &[String]) -> bool {
    let mut file = root.join("deploy/observability/alerts/rules.json");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--file"
            && let Some(p) = args.get(i + 1)
        {
            file = p.into();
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
        eprintln!("provision-alerts: GRAFANA_TOKEN is required");
        return false;
    }

    let Ok(raw) = fs::read_to_string(&file) else {
        eprintln!("provision-alerts: cannot read {}", file.display());
        return false;
    };
    let Ok(Value::Array(rules)) = serde_json::from_str::<Value>(&raw) else {
        eprintln!(
            "provision-alerts: expected JSON array in {}",
            file.display()
        );
        return false;
    };

    let grafana_url = match super::grafana::validate_url(&grafana_url) {
        Ok(url) => url,
        Err(e) => {
            eprintln!("provision-alerts: {e}");
            return false;
        }
    };
    let redact = super::grafana::Redactor::new(&grafana_url, &token);
    let client = match super::grafana::client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("provision-alerts: {e}");
            return false;
        }
    };

    for (index, rule) in rules.iter().enumerate() {
        if let Some(uid) = rule.get("uid")
            && !uid.is_null()
            && !uid
                .as_str()
                .is_some_and(|u| super::grafana::valid_alert_uid(u) || u.is_empty())
        {
            eprintln!(
                "provision-alerts: alert rule {} has an invalid uid",
                index + 1
            );
            return false;
        }
    }

    for rule in rules {
        let uid = rule.get("uid").and_then(Value::as_str).unwrap_or("unknown");
        let existing = client
            .get(format!(
                "{grafana_url}/api/v1/provisioning/alert-rules/{uid}"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());

        let resp = if existing {
            client
                .put(format!(
                    "{grafana_url}/api/v1/provisioning/alert-rules/{uid}"
                ))
                .bearer_auth(&token)
                .header("X-Disable-Provenance", "true")
                .json(&rule)
                .send()
                .await
        } else {
            client
                .post(format!("{grafana_url}/api/v1/provisioning/alert-rules"))
                .bearer_auth(&token)
                .header("X-Disable-Provenance", "true")
                .json(&rule)
                .send()
                .await
        };

        match resp {
            Ok(r) if r.status().is_success() => {
                println!("provisioned alert rule: {}", redact.text(uid));
            }
            Ok(r) => {
                let st = r.status().as_u16();
                let txt = r.text().await.unwrap_or_default();
                eprintln!(
                    "provision-alerts: {} returned HTTP {st}: {}",
                    redact.text(uid),
                    redact.text(&txt)
                );
                return false;
            }
            Err(e) => {
                eprintln!(
                    "provision-alerts: {} failed: {}",
                    redact.text(uid),
                    redact.error(e)
                );
                return false;
            }
        }
    }
    true
}

/// Standalone subcommand to collect and push costs + uptime + services once.
pub(crate) async fn run_costs_uptime_once(
    http: &reqwest::Client,
    vm_client: &reqwest::Client,
) -> Result<usize, String> {
    let ts_ms = now_ms();
    let gh_token = super::configured_github_token();
    let hcloud_token = env::var("HCLOUD_TOKEN").unwrap_or_default();
    let scw_key = env::var("SCW_SECRET_KEY").unwrap_or_default();
    let fly_token = env::var("FLY_API_TOKEN").unwrap_or_default();
    let cf_token = env::var("CLOUDFLARE_API_TOKEN").unwrap_or_default();

    let mut lines = Vec::new();
    collect_costs(http, &gh_token, &hcloud_token, &scw_key, ts_ms, &mut lines).await;
    collect_uptime_and_services(http, &gh_token, &fly_token, &cf_token, ts_ms, &mut lines).await;
    lines.push(fmt_metric(
        "tachyk_dev_metrics_collector_up",
        &[("collector", "costs_uptime")],
        1.0,
        Some(ts_ms),
    ));
    push_metrics(vm_client, &lines).await?;
    Ok(lines.len())
}

fn current_month_start_secs(now_s: i64) -> i64 {
    let iso = super::format_iso8601_utc(now_s);
    let prefix = iso.get(0..7).unwrap_or("2026-12");
    parse_iso8601_secs(&format!("{prefix}-01T00:00:00Z")).unwrap_or(now_s)
}
