//! Shared, conditional, and rate-limited GitHub API reads for the metrics collector.

use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const MIN_INTERVAL_MS: i64 = 60_000;
const REQUEST_SPACING_MS: i64 = 250;
const RETENTION_MS: i64 = 86_400_000;

struct Guard {
    _file: Option<fs::File>,
    _memory: tokio::sync::MutexGuard<'static, ()>,
}

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static MEMORY: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();

fn memory() -> &'static Mutex<HashMap<String, Value>> {
    MEMORY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now() -> i64 {
    super::now_ms()
}

fn hash(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn private_open(path: &Path, truncate: bool) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).read(true).truncate(truncate);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

async fn lock(dir: Option<&Path>) -> Result<Guard, String> {
    let memory = LOCK.lock().await;
    let mut file = None;
    if let Some(dir) = dir {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            match fs::DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("GitHub cache directory: {e}")),
            }
            let meta =
                fs::symlink_metadata(dir).map_err(|e| format!("GitHub cache directory: {e}"))?;
            if !meta.is_dir() {
                return Err("GitHub cache path is not a directory".into());
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("GitHub cache permissions: {e}"))?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(dir).map_err(|e| format!("GitHub cache directory: {e}"))?;
        let f = private_open(&dir.join("lock"), false)
            .map_err(|e| format!("GitHub cache lock: {e}"))?;
        let started = now();
        loop {
            match f.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) => {
                    if now() - started > 120_000 {
                        return Err("timed out waiting for GitHub cache lock".into());
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => return Err(format!("GitHub cache lock: {e}")),
            }
        }
        file = Some(f);
    }
    Ok(Guard {
        _file: file,
        _memory: memory,
    })
}

fn load(dir: Option<&Path>, key: &str) -> Value {
    let value = if let Some(dir) = dir {
        fs::read(dir.join(format!("{key}.json")))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
    } else {
        memory().lock().ok().and_then(|m| m.get(key).cloned())
    };
    value.unwrap_or_else(|| json!({}))
}

fn save(dir: Option<&Path>, key: &str, value: &Value) -> Result<(), String> {
    if let Some(dir) = dir {
        let tmp = dir.join(format!("{key}.tmp"));
        let dest = dir.join(format!("{key}.json"));
        let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        let result = (|| -> std::io::Result<()> {
            let mut f = private_open(&tmp, true)?;
            f.write_all(&bytes)?;
            fs::rename(&tmp, &dest)
        })();
        result.map_err(|e| format!("GitHub cache write: {e}"))
    } else {
        memory()
            .lock()
            .map_err(|_| "GitHub cache lock poisoned".to_string())?
            .insert(key.to_string(), value.clone());
        Ok(())
    }
}

fn cleanup(dir: Option<&Path>, global: &mut Value) {
    let t = now();
    if t - global["cleaned"].as_i64().unwrap_or(0) < 3_600_000 {
        return;
    }
    global["cleaned"] = json!(t);
    if let Some(dir) = dir {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some("json")
                    || p.file_name().and_then(|x| x.to_str()) == Some("global.json")
                {
                    continue;
                }
                let old = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age.as_millis() > RETENTION_MS as u128);
                if old {
                    let _ = fs::remove_file(p);
                }
            }
        }
    } else if let Ok(mut m) = memory().lock() {
        m.retain(|k, v| k == "global" || t - v["attempt"].as_i64().unwrap_or(t) < RETENTION_MS);
    }
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn cache_interval(url: &str) -> i64 {
    // Billing and membership change slowly.
    if url.ends_with("/settings/billing/usage") || url.contains("/members?per_page=100") {
        900_000
    } else {
        MIN_INTERVAL_MS
    }
}

fn backoff_until(h: &HeaderMap, t: i64, failures: u32) -> i64 {
    let exponential = (60_i64 * (1_i64 << failures.min(6))).min(3600);
    let retry = header(h, "retry-after")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= 0)
        .map(|v| t.saturating_add(v.saturating_mul(1000)));
    let reset = if header(h, "x-ratelimit-remaining") == Some("0") {
        header(h, "x-ratelimit-reset")
            .and_then(|v| v.parse::<i64>().ok())
            .map(|v| v.saturating_mul(1000).saturating_add(1000))
    } else {
        None
    };
    (t + exponential * 1000)
        .max(retry.unwrap_or(0))
        .max(reset.unwrap_or(0))
}

fn rate_limited(status: u16, h: &HeaderMap, body: &str) -> bool {
    let body = body.to_ascii_lowercase();
    status == 429
        || (status == 403
            && (header(h, "retry-after").is_some()
                || header(h, "x-ratelimit-remaining") == Some("0")
                || body.contains("rate limit")
                || body.contains("rate-limit")
                || body.contains("secondary")
                || body.contains("abuse")))
}

fn cached_result(entry: &Value, url: &str) -> Result<Value, String> {
    if let Some(error) = entry["error"].as_str() {
        Err(error.to_string())
    } else if entry.get("body").is_some() {
        Ok(entry["body"].clone())
    } else {
        Err(format!(
            "GET {url} is waiting for the next permitted GitHub request"
        ))
    }
}

fn scoped_token<'a>(token: &'a str, dedicated: &'a str, url: &str) -> &'a str {
    // Never send GitHub credentials to other services, such as OpenSSF Scorecard.
    let github = reqwest::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str() == Some("api.github.com")
            && u.port_or_known_default() == Some(443)
            && u.username().is_empty()
            && u.password().is_none()
    });
    if !github {
        ""
    } else if dedicated.trim().is_empty() {
        token
    } else {
        dedicated.trim()
    }
}

pub(crate) async fn get(client: &reqwest::Client, token: &str, url: &str) -> Result<Value, String> {
    let dedicated = env::var("METRICS_GITHUB_TOKEN").unwrap_or_default();
    let token = scoped_token(token, &dedicated, url);
    let dir: Option<PathBuf> = env::var_os("TACHYK_GITHUB_CACHE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    get_with_dir(client, token, url, dir.as_deref()).await
}

async fn get_with_dir(
    client: &reqwest::Client,
    token: &str,
    url: &str,
    dir: Option<&Path>,
) -> Result<Value, String> {
    let _guard = lock(dir).await?;
    let key = hash(&format!("{token}\n{url}"));
    let mut global = load(dir, "global");
    let mut entry = load(dir, &key);
    let mut t = now();
    let interval = cache_interval(url).max(entry["poll_interval"].as_i64().unwrap_or(0));

    if let Some(attempt) = entry["attempt"].as_i64()
        && t - attempt < interval
    {
        return cached_result(&entry, url);
    }

    let blocked = global["blocked_until"].as_i64().unwrap_or(0);
    if t < blocked {
        return Err(format!(
            "GET {url} skipped: GitHub backoff for another {} seconds",
            (blocked - t + 999) / 1000
        ));
    }

    let last = global["last_request"].as_i64().unwrap_or(0);
    if t >= last && t - last < REQUEST_SPACING_MS {
        tokio::time::sleep(Duration::from_millis(
            (REQUEST_SPACING_MS - (t - last)) as u64,
        ))
        .await;
        t = now();
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static("tachyk-dev-metrics/1.0"),
    );
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/vnd.github+json"),
    );
    if !token.is_empty() {
        let mut val = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| "invalid GitHub token header".to_string())?;
        val.set_sensitive(true);
        headers.insert(AUTHORIZATION, val);
    }
    if entry.get("body").is_some()
        && let Some(etag) = entry["etag"].as_str()
        && let Ok(v) = HeaderValue::from_str(etag)
    {
        headers.insert("if-none-match", v);
    }

    // Persist the attempt first so a restart cannot immediately repeat the request.
    entry["attempt"] = json!(t);
    entry["error"] = json!(format!("GET {url} did not complete"));
    cleanup(dir, &mut global);
    global["last_request"] = json!(t);
    save(dir, &key, &entry)?;
    save(dir, "global", &global)?;

    let resp = match client.get(url).headers(headers).send().await {
        Ok(r) => r,
        Err(e) => {
            let error = format!("GET {url} failed: {}", e.without_url());
            entry["error"] = json!(error);
            save(dir, &key, &entry)?;
            return Err(error);
        }
    };
    let status = resp.status().as_u16();
    let h = resp.headers().clone();
    let finished = now();

    entry["poll_interval"] = json!(
        header(&h, "x-poll-interval")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0)
            .clamp(0, 86_400)
            * 1000
    );

    let result = if status == 304 && entry.get("body").is_some() {
        entry["error"] = Value::Null;
        if let Some(etag) = header(&h, "etag") {
            entry["etag"] = json!(etag);
        }
        Ok(entry["body"].clone())
    } else if (200..300).contains(&status) {
        match resp.json::<Value>().await {
            Ok(body) => {
                entry["body"] = body.clone();
                entry["etag"] = header(&h, "etag").map_or(Value::Null, |v| json!(v));
                entry["error"] = Value::Null;
                Ok(body)
            }
            Err(e) => {
                let error = format!("invalid JSON from {url}: {}", e.without_url());
                entry["error"] = json!(error);
                Err(error)
            }
        }
    } else {
        let body = resp.text().await.unwrap_or_default();
        let error = format!("GET {url} returned HTTP {status}");
        entry["error"] = json!(error);
        if rate_limited(status, &h, &body) {
            let failures = global["failures"].as_u64().unwrap_or(0) as u32;
            let until = backoff_until(&h, finished, failures);
            global["failures"] = json!(failures.saturating_add(1));
            global["blocked_until"] = json!(until);
            eprintln!(
                "dev-metrics: GitHub rate limit (HTTP {status}); pausing GitHub requests for {} seconds",
                (until - finished + 999) / 1000
            );
        } else if matches!(status, 403 | 404 | 410) {
            // Permission errors and disabled features are unlikely to change quickly.
            entry["poll_interval"] = json!(900_000);
        }
        if matches!(status, 401 | 403 | 404 | 410) {
            entry["etag"] = Value::Null;
        }
        Err(error)
    };

    if result.is_ok() {
        global["failures"] = json!(0);
    }
    if header(&h, "x-ratelimit-remaining") == Some("0")
        && global["blocked_until"].as_i64().unwrap_or(0) <= finished
    {
        global["blocked_until"] = json!(backoff_until(&h, finished, 0));
    }
    save(dir, &key, &entry)?;
    save(dir, "global", &global)?;

    if env::var_os("TACHYK_GITHUB_TRACE").is_some_and(|v| v == "1") {
        eprintln!("dev-metrics: GitHub GET {url} -> {status}");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn github_tokens_are_only_sent_to_github() {
        let gh = "https://api.github.com/orgs/tachyk/actions/runners";
        assert_eq!(scoped_token("default", "", gh), "default");
        assert_eq!(scoped_token("default", "dedicated", gh), "dedicated");
        for url in [
            "https://api.securityscorecards.dev/projects/github.com/tachyk/tachyk",
            "http://api.github.com/user",
            "https://api.github.com.example.org/user",
            "https://api.github.com:8443/user",
            "https://user@api.github.com/user",
        ] {
            assert_eq!(scoped_token("default", "dedicated", url), "");
            assert_eq!(scoped_token("default", "", url), "");
        }
    }

    #[test]
    fn backoff_honors_github_limits() {
        let mut h = HeaderMap::new();
        assert_eq!(backoff_until(&h, 0, 0), 60_000);
        assert_eq!(backoff_until(&h, 0, 1), 120_000);
        h.insert("retry-after", HeaderValue::from_static("300"));
        assert!(rate_limited(403, &h, ""));
        assert_eq!(backoff_until(&h, 0, 0), 300_000);
        let mut h = HeaderMap::new();
        assert!(!rate_limited(403, &h, "Resource not accessible"));
        assert!(rate_limited(
            403,
            &h,
            "You have exceeded a secondary rate limit"
        ));
        assert!(rate_limited(429, &h, ""));
        h.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
        h.insert("x-ratelimit-reset", HeaderValue::from_static("1000"));
        assert_eq!(backoff_until(&h, 0, 0), 1_001_000);
    }

    #[tokio::test]
    async fn caches_revalidates_and_pauses_requests() {
        let dir = env::temp_dir().join(format!(
            "tachyk-github-cache-test-{}-{}",
            std::process::id(),
            now()
        ));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for (i, stream) in listener.incoming().take(3).enumerate() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    request.push_str(&line);
                }
                seen.push(request.to_ascii_lowercase());
                let response = match i {
                    0 => {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"v1\"\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}"
                    }
                    1 => "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                    _ => {
                        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                };
                stream.write_all(response.as_bytes()).unwrap();
            }
            seen
        });
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .unwrap();
        let url = format!("http://{addr}/data");
        let d = Some(dir.as_path());
        assert_eq!(
            get_with_dir(&client, "", &url, d).await.unwrap(),
            json!({"a":1})
        );
        assert_eq!(
            get_with_dir(&client, "", &url, d).await.unwrap(),
            json!({"a":1})
        );
        let key = hash(&format!("\n{url}"));
        for i in 0..2 {
            let mut e = load(d, &key);
            e["attempt"] = json!(now() - 61_000);
            save(d, &key, &e).unwrap();
            let r = get_with_dir(&client, "", &url, d).await;
            if i == 0 {
                assert_eq!(r.unwrap(), json!({"a":1}));
            } else {
                assert!(r.unwrap_err().contains("429"));
            }
        }
        let other = format!("http://{addr}/other");
        assert!(
            get_with_dir(&client, "", &other, d)
                .await
                .unwrap_err()
                .contains("backoff")
        );
        let seen = server.join().unwrap();
        assert!(!seen[0].contains("if-none-match"));
        assert!(seen[1].contains("if-none-match: \"v1\""));
        fs::remove_dir_all(dir).unwrap();
    }
}
