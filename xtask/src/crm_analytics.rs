//! Cloudflare analytics for crm.tachyk.com and the tachyk-crm Worker.
//! Only aggregated counts are exported. Client IP addresses are never stored.

use reqwest::header::AUTHORIZATION;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::env;

use super::{fmt_metric, format_iso8601_utc as iso, now_ms, parse_iso8601_secs, push_metrics};

const ZONE: &str = "74c47895ac03c86814ef8e20d08e783e";
const ACCOUNT: &str = "293beb255ccb1c0ff4cfa04a14b8e895";
const HOST: &str = "crm.tachyk.com";
const WORKER: &str = "tachyk-crm";
const LIMIT: usize = 10_000;

fn num(v: &Value, p: &str) -> f64 {
    v.pointer(p).and_then(Value::as_f64).unwrap_or(0.0)
}

fn text(v: &Value, p: &str) -> String {
    match v.pointer(p) {
        Some(Value::String(s)) if !s.is_empty() => {
            s.chars().filter(|c| !c.is_control()).take(140).collect()
        }
        Some(Value::Number(n)) => n.to_string(),
        _ => "unknown".to_string(),
    }
}

fn arr<'a>(v: &'a Value, p: &str) -> Option<&'a Vec<Value>> {
    v.pointer(p).and_then(Value::as_array)
}

fn is_cached(s: &str) -> bool {
    matches!(s, "hit" | "stale" | "updating" | "revalidated")
}

/// Replace identifiers in request paths before storing them as metric labels.
fn safe_path(path: &str) -> String {
    path.split(['?', '#'])
        .next()
        .unwrap_or("")
        .split('/')
        .map(|s| {
            let digits = !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
            if digits || s.len() >= 20 || s.contains('@') || s.contains('%') {
                ":id"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn hour(v: &Value, p: &str) -> Option<i64> {
    v.pointer(p)
        .and_then(Value::as_str)
        .and_then(parse_iso8601_secs)
}

fn top(counts: BTreeMap<String, f64>, n: usize) -> Vec<(String, f64)> {
    let mut sorted: Vec<_> = counts.into_iter().collect();
    sorted.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    sorted.truncate(n);
    sorted
}

struct Out {
    lines: Vec<String>,
    now: i64,
}

impl Out {
    fn put(&mut self, name: &str, labels: &[(&str, &str)], value: f64, at: Option<i64>) {
        let mut all = vec![("host", HOST)];
        all.extend_from_slice(labels);
        let ts = at.unwrap_or(self.now);
        self.lines.push(fmt_metric(
            &format!("tachyk_crm_{name}"),
            &all,
            value,
            Some(ts),
        ));
    }

    fn availability(&mut self, dataset: &str, ok: bool) {
        self.put(
            "analytics_available",
            &[("dataset", dataset)],
            if ok { 1.0 } else { 0.0 },
            None,
        );
    }

    fn breakdown(&mut self, dimension: &str, counts: BTreeMap<String, f64>) {
        for (item, count) in top(counts, 10) {
            self.put(
                "top_requests_24h",
                &[("dimension", dimension), ("item", &item)],
                count,
                None,
            );
        }
    }
}

/// Run a read-only GraphQL query. All substituted literals are generated timestamps
/// or compile-time constants, never user input.
async fn query(
    http: &reqwest::Client,
    token: &str,
    dataset: &str,
    body: &str,
    worker: bool,
    now: i64,
) -> Option<Value> {
    // Stay slightly below the 24-hour maximum query range of the Free plan.
    let since = iso(now / 1000 - 86_340);
    let until = iso(now / 1000);
    let q = body
        .replace(
            "@TIME@",
            &format!("datetime_geq: \"{since}\", datetime_leq: \"{until}\""),
        )
        .replace("@HOST@", &format!("clientRequestHttpHost: \"{HOST}\""));
    let scope = if worker {
        format!("accounts(filter: {{accountTag: \"{ACCOUNT}\"}})")
    } else {
        format!("zones(filter: {{zoneTag: \"{ZONE}\"}})")
    };
    let resp = match http
        .post("https://api.cloudflare.com/client/v4/graphql")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .json(&json!({"query": format!("{{ viewer {{ {scope} {{ {q} }} }} }}")}))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "crm-analytics: {dataset}: request failed: {}",
                e.without_url()
            );
            return None;
        }
    };
    let status = resp.status();
    let Ok(val) = resp.json::<Value>().await else {
        eprintln!(
            "crm-analytics: {dataset}: invalid response (HTTP {})",
            status.as_u16()
        );
        return None;
    };
    if !status.is_success() || arr(&val, "/errors").is_some_and(|e| !e.is_empty()) {
        let msg = arr(&val, "/errors")
            .map(|e| {
                e.iter()
                    .filter_map(|x| x.get("message").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .unwrap_or_default();
        eprintln!(
            "crm-analytics: {dataset}: HTTP {}: {}",
            status.as_u16(),
            msg
        );
        return None;
    }
    val.pointer(if worker {
        "/data/viewer/accounts/0"
    } else {
        "/data/viewer/zones/0"
    })
    .filter(|v| v.is_object())
    .cloned()
}

pub(crate) async fn collect(http: &reqwest::Client, token: &str, lines: &mut Vec<String>) -> bool {
    if token.is_empty() {
        return false;
    }
    let now = now_ms();
    let mut out = Out {
        lines: Vec::new(),
        now,
    };
    let group = |alias: &str, field: &str, limit: u32| {
        format!(
            " {alias}: httpRequestsAdaptiveGroups(limit: {limit}, filter: {{@TIME@, @HOST@}}, orderBy: [count_DESC]) {{ count dimensions {{ {field} }} }} "
        )
    };
    let hourly = "hourly: httpRequestsAdaptiveGroups(limit: 1000, filter: {@TIME@, @HOST@}, orderBy: [datetimeHour_ASC]) { count sum { edgeResponseBytes visits } dimensions { datetimeHour cacheStatus securityAction edgeResponseStatus } }";
    // Query breakdowns separately to respect the Free plan's maximum number of fields.
    let country = group("country", "clientCountryName", 10);
    let path = group("path", "clientRequestPath", 100);
    let agent = group("agent", "userAgent", 10);
    let asn = group("asn", "clientAsnDescription", 10);
    let q = |name: &'static str, body: &str| {
        let body = body.to_string();
        async move { query(http, token, name, &body, false, now).await }
    };

    let (h, c, p, u) = tokio::join!(
        q("httpRequestsAdaptiveGroups", hourly),
        q("countries", &country),
        q("paths", &path),
        q("user agents", &agent),
    );
    let worker_query = format!(
        r#"total: workersInvocationsAdaptive(limit: 10, filter: {{@TIME@, scriptName: "{WORKER}"}}) {{ sum {{ requests errors subrequests }} quantiles {{ cpuTimeP50 cpuTimeP99 }} }}
 hourly: workersInvocationsAdaptive(limit: 100, filter: {{@TIME@, scriptName: "{WORKER}"}}, orderBy: [datetimeHour_ASC]) {{ sum {{ requests errors }} quantiles {{ cpuTimeP50 cpuTimeP99 }} dimensions {{ datetimeHour }} }}"#
    );
    let (a, v, f, w) = tokio::join!(
        q("ASN", &asn),
        q(
            "unique visitors",
            "visitors: httpRequestsAdaptiveGroups(limit: 10000, filter: {@TIME@, @HOST@}) { dimensions { clientIp } }"
        ),
        q(
            "firewallEventsAdaptive",
            "firewallEventsAdaptive(limit: 10000, filter: {@TIME@, @HOST@}, orderBy: [datetime_DESC]) { action source description datetime sampleInterval clientAsn clientAsnDescription }"
        ),
        query(
            http,
            token,
            "workersInvocationsAdaptive",
            &worker_query,
            true,
            now,
        ),
    );

    let mut ok = true;
    let rows = h.as_ref().and_then(|d| arr(d, "/hourly"));
    out.availability("httpRequestsAdaptiveGroups", rows.is_some());
    if let Some(rows) = rows {
        if rows.len() >= 1000 {
            eprintln!("crm-analytics: hourly HTTP query reached its row limit");
            ok = false;
        } else {
            write_http(rows, &mut out);
        }
    } else {
        ok = false;
    }

    for (dimension, key, field, data) in [
        ("country", "/country", "/dimensions/clientCountryName", &c),
        ("path", "/path", "/dimensions/clientRequestPath", &p),
        ("user_agent", "/agent", "/dimensions/userAgent", &u),
        ("asn", "/asn", "/dimensions/clientAsnDescription", &a),
    ] {
        let rows = data.as_ref().and_then(|d| arr(d, key));
        out.availability(dimension, rows.is_some());
        if let Some(rows) = rows {
            let mut counts = BTreeMap::new();
            for row in rows {
                let mut item = text(row, field);
                if dimension == "path" {
                    item = safe_path(&item);
                }
                *counts.entry(item).or_insert(0.0) += num(row, "/count");
            }
            out.breakdown(dimension, counts);
        } else if dimension != "asn" {
            ok = false;
        }
    }

    let visitors = v.as_ref().and_then(|d| arr(d, "/visitors"));
    out.availability("unique_visitors", visitors.is_some());
    if let Some(visitors) = visitors {
        let unique: BTreeSet<&str> = visitors
            .iter()
            .filter_map(|r| r.pointer("/dimensions/clientIp").and_then(Value::as_str))
            .filter(|ip| !ip.is_empty())
            .collect();
        out.put("unique_visitors_24h", &[], unique.len() as f64, None);
    } else {
        ok = false;
    }

    let events = f.as_ref().and_then(|d| arr(d, "/firewallEventsAdaptive"));
    out.availability("firewallEventsAdaptive", events.is_some());
    if let Some(events) = events {
        write_firewall(events, &mut out);
    } else {
        ok = false;
    }

    out.availability("workersInvocationsAdaptive", w.is_some());
    if let Some(w) = &w {
        if let Some(t) = arr(w, "/total").and_then(|a| a.first()) {
            let l = [("worker", WORKER)];
            out.put("worker_invocations_24h", &l, num(t, "/sum/requests"), None);
            out.put("worker_errors_24h", &l, num(t, "/sum/errors"), None);
            out.put(
                "worker_subrequests_24h",
                &l,
                num(t, "/sum/subrequests"),
                None,
            );
        } else if arr(w, "/total").is_some() {
            let l = [("worker", WORKER)];
            out.put("worker_invocations_24h", &l, 0.0, None);
            out.put("worker_errors_24h", &l, 0.0, None);
        }
        for (key, suffix, historical) in [("/total", "24h", false), ("/hourly", "hourly", true)] {
            for row in arr(w, key).into_iter().flatten() {
                let ts = if historical {
                    let Some(h) = hour(row, "/dimensions/datetimeHour") else {
                        continue;
                    };
                    Some(h * 1000)
                } else {
                    None
                };
                if historical {
                    out.put(
                        "worker_hourly_invocations",
                        &[("worker", WORKER)],
                        num(row, "/sum/requests"),
                        ts,
                    );
                    out.put(
                        "worker_hourly_errors",
                        &[("worker", WORKER)],
                        num(row, "/sum/errors"),
                        ts,
                    );
                }
                // Cloudflare reports Worker CPU time in microseconds.
                for (field, quantile) in [("cpuTimeP50", "p50"), ("cpuTimeP99", "p99")] {
                    if let Some(cpu) = row
                        .pointer(&format!("/quantiles/{field}"))
                        .and_then(Value::as_f64)
                    {
                        out.put(
                            &format!("worker_cpu_milliseconds_{suffix}"),
                            &[("worker", WORKER), ("quantile", quantile)],
                            cpu / 1_000.0,
                            ts,
                        );
                    }
                }
            }
        }
    } else {
        ok = false;
    }

    if !write_history(http, token, &mut out).await {
        eprintln!("crm-analytics: historical sparkline data could not be fully collected");
    }

    // Use the exact rolling 24-hour values as the final points of the summary sparklines.
    for (total, trend) in [
        ("requests_24h", "trend_requests"),
        ("unique_visitors_24h", "trend_unique_visitors"),
        ("data_served_bytes_24h", "trend_data_served_bytes"),
        ("cached_requests_ratio_24h", "trend_cached_ratio"),
        (
            "security_mitigated_requests_24h",
            "trend_security_mitigated",
        ),
    ] {
        let total_prefix = format!("tachyk_crm_{total}{{host=\"{HOST}\"}} ");
        let trend_prefix = format!("tachyk_crm_{trend}{{host=\"{HOST}\"}} ");
        let suffix = format!(" {}", out.now);
        let exact = out.lines.iter().find_map(|l| {
            l.strip_prefix(&total_prefix)
                .and_then(|v| v.split_whitespace().next())
                .map(str::to_string)
        });
        if let Some(exact) = exact {
            for line in &mut out.lines {
                if line.starts_with(&trend_prefix) && line.ends_with(&suffix) {
                    *line = format!("{trend_prefix}{exact}{suffix}");
                }
            }
        }
    }

    lines.extend(out.lines);
    ok
}

fn mitigated(action: &str) -> bool {
    matches!(
        action,
        "block"
            | "drop"
            | "connectionClose"
            | "challenge"
            | "jschallenge"
            | "managed_challenge"
            | "rate_limit"
    )
}

/// Reconstruct rolling 24-hour windows from the previous two days so that the
/// summary sparklines contain real history immediately after deployment.
async fn write_history(http: &reqwest::Client, token: &str, out: &mut Out) -> bool {
    let current = (out.now / 1000 / 3600) * 3600;
    let traffic = "traffic: httpRequestsAdaptiveGroups(limit: 10000, filter: {@TIME@, @HOST@}) { count sum { edgeResponseBytes } dimensions { datetimeHour cacheStatus securityAction } }";
    let visitors = "visitors: httpRequestsAdaptiveGroups(limit: 10000, filter: {@TIME@, @HOST@}) { dimensions { datetimeHour clientIp } }";
    let middle = current - 23 * 3600;
    let ranges = [(current - 46 * 3600, middle - 1), (middle, out.now / 1000)];
    let fetch = |name: &'static str, body: &str, range: (i64, i64)| {
        let body = body.replace(
            "@TIME@",
            &format!(
                "datetime_geq: \"{}\", datetime_leq: \"{}\"",
                iso(range.0),
                iso(range.1)
            ),
        );
        let now = out.now;
        async move { query(http, token, name, &body, false, now).await }
    };
    let (t1, t2, v1, v2) = tokio::join!(
        fetch("traffic history", traffic, ranges[0]),
        fetch("traffic history", traffic, ranges[1]),
        fetch("visitor history", visitors, ranges[0]),
        fetch("visitor history", visitors, ranges[1]),
    );
    let combine = |a: Option<Value>, b: Option<Value>, key: &str| -> Option<Vec<Value>> {
        let a = arr(a.as_ref()?, key)?;
        let b = arr(b.as_ref()?, key)?;
        if a.len() >= LIMIT || b.len() >= LIMIT {
            return None;
        }
        Some(a.iter().chain(b.iter()).cloned().collect())
    };
    let t = combine(t1, t2, "/traffic");
    let v = combine(v1, v2, "/visitors");
    let ok = t.is_some() && v.is_some();
    out.availability("traffic_history", ok);

    if let Some(t) = &t {
        // cached requests, uncached requests, bytes, mitigated requests
        let mut buckets: BTreeMap<i64, [f64; 4]> = BTreeMap::new();
        for row in t {
            if let Some(h) = hour(row, "/dimensions/datetimeHour") {
                let e = buckets.entry(h).or_insert([0.0; 4]);
                let n = num(row, "/count");
                let i = usize::from(!is_cached(&text(row, "/dimensions/cacheStatus")));
                e[i] += n;
                e[2] += num(row, "/sum/edgeResponseBytes");
                if mitigated(&text(row, "/dimensions/securityAction")) {
                    e[3] += n;
                }
            }
        }
        for back in 0..24 {
            let h = current - back * 3600;
            let mut sum = [0.0; 4];
            for (_, e) in buckets.range((h - 23 * 3600)..=h) {
                for i in 0..4 {
                    sum[i] += e[i];
                }
            }
            // The current bucket is stamped now; completed buckets at the end of their hour.
            let ts = Some(if back == 0 {
                out.now
            } else {
                (h + 3600 - 1) * 1000
            });
            let total = sum[0] + sum[1];
            out.put("trend_requests", &[], total, ts);
            out.put("trend_data_served_bytes", &[], sum[2], ts);
            out.put("trend_security_mitigated", &[], sum[3], ts);
            if total > 0.0 {
                out.put("trend_cached_ratio", &[], sum[0] / total, ts);
            }
        }
    }
    if let Some(v) = &v {
        let mut buckets: BTreeMap<i64, BTreeSet<&str>> = BTreeMap::new();
        for row in v {
            if let (Some(h), Some(ip)) = (
                hour(row, "/dimensions/datetimeHour"),
                row.pointer("/dimensions/clientIp").and_then(Value::as_str),
            ) && !ip.is_empty()
            {
                buckets.entry(h).or_default().insert(ip);
            }
        }
        for back in 0..24 {
            let h = current - back * 3600;
            let unique: BTreeSet<&str> = buckets
                .range((h - 23 * 3600)..=h)
                .flat_map(|(_, ips)| ips.iter().copied())
                .collect();
            let ts = Some(if back == 0 {
                out.now
            } else {
                (h + 3600 - 1) * 1000
            });
            out.put("trend_unique_visitors", &[], unique.len() as f64, ts);
        }
    }
    ok
}

fn recent_hours(now: i64) -> Vec<i64> {
    let current = (now / 1000 / 3600) * 3600;
    (0..24).map(|i| current - i * 3600).collect()
}

#[derive(Default, Clone, Copy)]
struct Traffic {
    requests: [f64; 2],
    bytes: [f64; 2],
    blocked: f64,
}

fn write_http(rows: &[Value], out: &mut Out) {
    let mut hours: BTreeMap<i64, Traffic> = recent_hours(out.now)
        .into_iter()
        .map(|h| (h, Traffic::default()))
        .collect();
    let mut total = Traffic::default();
    let mut visits = 0.0;
    let mut statuses: BTreeMap<u64, f64> = BTreeMap::new();
    let mut classes: BTreeMap<&str, f64> = ["2xx", "3xx", "4xx", "5xx"]
        .into_iter()
        .map(|c| (c, 0.0))
        .collect();

    for row in rows {
        let count = num(row, "/count");
        let bytes = num(row, "/sum/edgeResponseBytes");
        let cache = if is_cached(&text(row, "/dimensions/cacheStatus")) {
            0
        } else {
            1
        };
        let mitigated = matches!(
            text(row, "/dimensions/securityAction").as_str(),
            "block"
                | "drop"
                | "connectionClose"
                | "challenge"
                | "jschallenge"
                | "managed_challenge"
                | "rate_limit"
        );
        let h = hour(row, "/dimensions/datetimeHour").unwrap_or(0);
        let e = hours.entry(h).or_default();
        e.requests[cache] += count;
        e.bytes[cache] += bytes;
        total.requests[cache] += count;
        total.bytes[cache] += bytes;
        if mitigated {
            e.blocked += count;
            total.blocked += count;
        }
        visits += num(row, "/sum/visits");
        let code = num(row, "/dimensions/edgeResponseStatus") as u64;
        *statuses.entry(code).or_insert(0.0) += count;
        let class = match code {
            200..=299 => "2xx",
            300..=399 => "3xx",
            400..=499 => "4xx",
            500..=599 => "5xx",
            _ => "other",
        };
        *classes.entry(class).or_insert(0.0) += count;
    }

    let requests = total.requests[0] + total.requests[1];
    out.put("requests_24h", &[], requests, None);
    out.put(
        "data_served_bytes_24h",
        &[],
        total.bytes[0] + total.bytes[1],
        None,
    );
    out.put("visits_24h", &[], visits, None);
    out.put("security_mitigated_requests_24h", &[], total.blocked, None);
    if requests > 0.0 {
        out.put(
            "cached_requests_ratio_24h",
            &[],
            total.requests[0] / requests,
            None,
        );
    }
    for (h, t) in hours {
        let ts = Some(h * 1000);
        for (i, cache) in ["cached", "uncached"].into_iter().enumerate() {
            out.put("hourly_requests", &[("cache", cache)], t.requests[i], ts);
            out.put(
                "hourly_data_served_bytes",
                &[("cache", cache)],
                t.bytes[i],
                ts,
            );
        }
        out.put("hourly_security_mitigated_requests", &[], t.blocked, ts);
        let n = t.requests[0] + t.requests[1];
        if n > 0.0 {
            out.put("hourly_cached_ratio", &[], t.requests[0] / n, ts);
        }
    }
    for (code, count) in &statuses {
        out.put(
            "status_requests_24h",
            &[("status", &code.to_string())],
            *count,
            None,
        );
    }
    for code in [403, 429] {
        out.put(
            &format!("host_http_{code}_24h"),
            &[],
            statuses.get(&code).copied().unwrap_or(0.0),
            None,
        );
    }
    for (class, count) in classes {
        out.put(
            "status_class_requests_24h",
            &[("class", class)],
            count,
            None,
        );
    }
}

fn write_firewall(events: &[Value], out: &mut Out) {
    let mut total = 0.0;
    let mut blocked = 0.0;
    let mut limited = 0.0;
    let mut by_source: BTreeMap<(String, String), f64> = BTreeMap::new();
    let mut by_rule: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_asn: BTreeMap<String, f64> = BTreeMap::new();
    let mut hourly: BTreeMap<i64, [f64; 2]> = recent_hours(out.now)
        .into_iter()
        .map(|h| (h, [0.0; 2]))
        .collect();
    for e in events {
        let weight = e
            .get("sampleInterval")
            .and_then(Value::as_f64)
            .unwrap_or(1.0)
            .max(1.0);
        let action = text(e, "/action");
        let source = text(e, "/source");
        let rate = source.to_ascii_lowercase().contains("ratelimit");
        total += weight;
        if matches!(action.as_str(), "block" | "drop" | "connectionClose") {
            blocked += weight;
        }
        if rate {
            limited += weight;
        }
        *by_source.entry((source, action)).or_insert(0.0) += weight;
        let description = e.get("description").and_then(Value::as_str).unwrap_or("");
        let rule = if description.is_empty() {
            text(e, "/source")
        } else {
            text(e, "/description")
        };
        *by_rule.entry(rule).or_insert(0.0) += weight;
        let asn = text(e, "/clientAsn");
        let asn_name = text(e, "/clientAsnDescription");
        let label = if asn == "unknown" {
            asn_name
        } else {
            format!("AS{asn} {asn_name}")
        };
        *by_asn.entry(label).or_insert(0.0) += weight;
        if let Some(t) = hour(e, "/datetime") {
            let bucket = hourly.entry((t / 3600) * 3600).or_insert([0.0; 2]);
            bucket[0] += weight;
            if rate {
                bucket[1] += weight;
            }
        }
    }
    if events.len() >= LIMIT {
        eprintln!(
            "crm-analytics: firewall event query reached its row limit; counts are lower bounds"
        );
    }
    out.put("firewall_events_24h", &[], total, None);
    out.put("firewall_blocked_24h", &[], blocked, None);
    out.put("firewall_rate_limited_24h", &[], limited, None);
    for ((source, action), count) in by_source {
        out.put(
            "firewall_events_by_source_24h",
            &[("source", &source), ("action", &action)],
            count,
            None,
        );
    }
    for (rule, count) in top(by_rule, 10) {
        out.put(
            "firewall_events_by_rule_24h",
            &[("rule", &rule)],
            count,
            None,
        );
    }
    for (asn, count) in top(by_asn, 10) {
        out.put("firewall_events_by_asn_24h", &[("asn", &asn)], count, None);
    }
    for (h, counts) in hourly {
        out.put("firewall_hourly_events", &[], counts[0], Some(h * 1000));
        out.put(
            "firewall_hourly_rate_limited",
            &[],
            counts[1],
            Some(h * 1000),
        );
    }
}

pub(crate) async fn run() -> bool {
    let token = env::var("CLOUDFLARE_API_TOKEN").unwrap_or_default();
    if token.is_empty() {
        eprintln!("crm-analytics: CLOUDFLARE_API_TOKEN is required");
        return false;
    }
    let result = async {
        let ca = super::load_ca_cert_pem()?;
        let http = super::build_http_client(None)?;
        let vm = super::build_http_client(ca.as_deref())?;
        let mut lines = Vec::new();
        let ok = collect(&http, &token, &mut lines).await;
        if ok {
            lines.push(fmt_metric(
                "tachyk_dev_metrics_collector_up",
                &[("collector", "crm_analytics")],
                1.0,
                Some(now_ms()),
            ));
        }
        for chunk in lines.chunks(1000) {
            push_metrics(&vm, chunk).await?;
        }
        println!("crm-analytics: pushed {} metric samples", lines.len());
        if ok {
            Ok(())
        } else {
            Err("one or more required Cloudflare datasets failed".to_string())
        }
    }
    .await;
    match result {
        Ok(()) => true,
        Err(e) => {
            eprintln!("crm-analytics: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_hide_identifiers() {
        assert_eq!(
            safe_path("/api/customers/123/notes"),
            "/api/customers/:id/notes"
        );
        assert_eq!(
            safe_path("/invite/0123456789abcdefghijklmnop"),
            "/invite/:id"
        );
        assert_eq!(
            safe_path("/api/sections/counts?token=x"),
            "/api/sections/counts"
        );
    }

    #[test]
    fn cache_and_firewall_aggregation() {
        let mut out = Out {
            lines: Vec::new(),
            now: 1_800_000_000_000,
        };
        let rows = [
            json!({"count": 3, "dimensions": {"datetimeHour": "2027-01-15T08:00:00Z", "cacheStatus": "hit", "edgeResponseStatus": 200}}),
            json!({"count": 1, "dimensions": {"datetimeHour": "2027-01-15T08:00:00Z", "cacheStatus": "dynamic", "edgeResponseStatus": 403, "securityAction": "block"}}),
        ];
        write_http(&rows, &mut out);
        assert!(out.lines.iter().any(|l| {
            l.starts_with("tachyk_crm_cached_requests_ratio_24h{host=\"crm.tachyk.com\"} 0.75")
        }));
        write_firewall(
            &[
                json!({"action":"block","source":"ratelimit","description":"limit","datetime":"2027-01-15T08:00:00Z","sampleInterval":2}),
            ],
            &mut out,
        );
        assert!(out.lines.iter().any(|l| {
            l.starts_with("tachyk_crm_firewall_rate_limited_24h{host=\"crm.tachyk.com\"} 2 ")
        }));
    }
}
