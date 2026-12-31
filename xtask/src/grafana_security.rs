//! Transport and logging protections for authenticated Grafana provisioning.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn forbidden_v4(ip: Ipv4Addr) -> bool {
    ip.is_link_local()
        || ip.octets()[0] == 0
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip == Ipv4Addr::new(100, 100, 100, 200)
}

fn forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let o = v6.octets();
            let tail = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
            if (s[0] & 0xffc0) == 0xfe80
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
            {
                return true;
            }
            if v6.is_loopback() {
                return false;
            }
            // IPv4-mapped, IPv4-compatible, IPv4-translated, and NAT64 addresses.
            let embedded = v6.to_ipv4().is_some()
                || (s[0] == 0
                    && s[1] == 0
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0xffff
                    && s[5] == 0)
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|v| *v == 0));
            if embedded && forbidden_v4(tail) {
                return true;
            }
            // 6to4 addresses carry an IPv4 address in the next 32 bits.
            s[0] == 0x2002 && forbidden_v4(Ipv4Addr::new(o[2], o[3], o[4], o[5]))
        }
    }
}

fn forbidden_domain(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    )
}

/// Validate a Grafana base URL without including its value in errors.
pub(crate) fn validate_url(raw: &str) -> Result<String, String> {
    let invalid = || "GRAFANA_URL must be an absolute https:// URL with a host".to_string();
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(invalid());
    }
    if !raw
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        || raw[8..].starts_with('/')
    {
        return Err(invalid());
    }
    let parsed = reqwest::Url::parse(raw).map_err(|_| invalid())?;
    if parsed.scheme() != "https" {
        return Err(invalid());
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(invalid)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("GRAFANA_URL must not contain credentials".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("GRAFANA_URL must not contain a query or fragment".to_string());
    }
    let literal = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let forbidden = match literal.parse::<IpAddr>() {
        Ok(ip) => forbidden_ip(ip),
        Err(_) => forbidden_domain(host),
    };
    if forbidden {
        return Err(
            "GRAFANA_URL must not point to a link-local, metadata, or reserved address".to_string(),
        );
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn check_resolved(addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, BoxError> {
    if addrs.is_empty() {
        return Err("Grafana host did not resolve to any address".into());
    }
    if addrs.iter().any(|addr| forbidden_ip(addr.ip())) {
        return Err("Grafana host resolves to a link-local, metadata, or reserved address".into());
    }
    Ok(addrs)
}

/// Connect only to the addresses checked during this resolution.
struct GrafanaResolver;

impl reqwest::dns::Resolve for GrafanaResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            if forbidden_domain(&host) {
                return Err("Grafana host is a forbidden metadata service".into());
            }
            let addrs = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let addrs = check_resolved(addrs)?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

pub(crate) fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("tachyk-dev-metrics/1.0")
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(GrafanaResolver))
        .build()
        .map_err(|_| "failed to build Grafana HTTPS client".to_string())
}

/// Grafana UIDs are a single path segment and safe to write as one log field.
pub(crate) fn valid_alert_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= 40
        && uid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) struct Redactor {
    url: String,
    token: String,
}

impl Redactor {
    pub(crate) fn new(url: &str, token: &str) -> Self {
        Self {
            url: url.to_string(),
            token: token.to_string(),
        }
    }

    pub(crate) fn text(&self, message: &str) -> String {
        let mut value = message.to_string();
        if !self.token.is_empty() {
            value = value.replace(&self.token, "[redacted]");
        }
        if self.url.is_empty() {
            value = super::redact_urls(&value);
        } else {
            value = super::metrics_push_error(&std::io::Error::other(value), &self.url, "", "");
        }
        value = redact_authorization(&value);
        value
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    }

    pub(crate) fn error(&self, error: reqwest::Error) -> String {
        let chain = super::metrics_push_error(&error.without_url(), &self.url, "", "");
        self.text(&chain)
    }
}

fn redact_authorization(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    let bytes = message.as_bytes();
    let mut out = String::with_capacity(message.len());
    let mut i = 0;
    while i < message.len() {
        let scheme = ["bearer ", "basic "]
            .into_iter()
            .find(|s| lower[i..].starts_with(s));
        if let Some(scheme) = scheme {
            out.push_str(&message[i..i + scheme.len()]);
            i += scheme.len();
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(bytes[i], b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'='))
            {
                i += 1;
            }
            if i > start {
                out.push_str("[redacted]");
            }
        } else if let Some(c) = message[i..].chars().next() {
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grafana_url_accepts_https_and_preserves_base_paths() {
        assert_eq!(
            validate_url("https://obs.tachyk.dev/"),
            Ok("https://obs.tachyk.dev".to_string())
        );
        assert_eq!(
            validate_url("https://obs.tachyk.dev/grafana/"),
            Ok("https://obs.tachyk.dev/grafana".to_string())
        );
        assert!(validate_url("HTTPS://grafana.example:3000").is_ok());
        assert!(validate_url("https://[2001:db8::1]").is_ok());
    }

    #[test]
    fn grafana_url_rejects_insecure_and_forbidden_destinations() {
        for url in [
            "",
            "obs.tachyk.dev",
            "http://obs.tachyk.dev",
            "http://127.0.0.1:3000",
            "ftp://obs.tachyk.dev",
            "https:obs.tachyk.dev",
            "https:///obs.tachyk.dev",
            "https://",
            "https://user:password@obs.tachyk.dev",
            "https://obs.tachyk.dev?token=value",
            "https://obs.tachyk.dev#fragment",
            "https://169.254.169.254",
            "https://2852039166",
            "https://0xa9fea9fe",
            "https://[fe80::1]",
            "https://[febf::1]",
            "https://[::ffff:169.254.169.254]",
            "https://[64:ff9b::a9fe:a9fe]",
            "https://[2002:a9fe:a9fe::1]",
            "https://[fd00:ec2::254]",
            "https://0.0.0.0",
            "https://[::]",
            "https://metadata.google.internal.",
            "https://obs.tachyk.dev\n",
            "https://obs.tachyk.dev/\\other",
        ] {
            if let Err(error) = validate_url(url) {
                assert!(!error.contains("password"));
                assert!(!error.contains("169.254"));
            } else {
                panic!("accepted an unsafe Grafana URL");
            }
        }
    }

    #[test]
    fn grafana_dns_rejects_results_containing_link_local_addresses() {
        let good: SocketAddr = "192.0.2.10:0".parse().unwrap();
        assert_eq!(check_resolved(vec![good]).unwrap(), vec![good]);
        for bad in ["169.254.169.254:0", "[fe80::1]:0", "[::ffff:169.254.1.1]:0"] {
            assert!(check_resolved(vec![good, bad.parse().unwrap()]).is_err());
        }
        assert!(check_resolved(Vec::new()).is_err());
    }

    #[test]
    fn grafana_client_refuses_http_before_connecting() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let result = client()
                .unwrap()
                .get(format!("http://{addr}/api/folders"))
                .bearer_auth("test-token")
                .send()
                .await;
            assert!(result.unwrap_err().is_builder());
        });
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn grafana_diagnostics_redact_credentials_urls_and_control_characters() {
        let redactor = Redactor::new("https://grafana.example/base", "grafana-test-token");
        let text = redactor.text(
            "failed https://grafana.example/base/api grafana.example grafana-test-token Bearer other-token\nnext",
        );
        for sensitive in [
            "grafana.example",
            "grafana-test-token",
            "other-token",
            "https://",
        ] {
            assert!(
                !text.contains(sensitive),
                "diagnostic exposed sensitive data"
            );
        }
        assert!(text.starts_with("failed "));
        assert_eq!(redactor.text("one\ntwo"), "one two");
    }

    #[test]
    fn grafana_alert_uids_are_single_safe_segments() {
        assert!(valid_alert_uid("tachyk-alert-main-red"));
        assert!(valid_alert_uid("unknown"));
        for uid in ["", "..", "../folders", "a/b", "a?b", "a#b", "a b", "a\nb"] {
            assert!(!valid_alert_uid(uid));
        }
    }
}
