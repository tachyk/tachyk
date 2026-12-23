//! Kubernetes Gateway API (`gateway.networking.k8s.io/v1`) models and HTTP routing engine.
//!
//! Supports `GatewayClass`, `Gateway`, and `HTTPRoute` with hostname (exact and wildcard),
//! path (`Exact` and `PathPrefix` with longest-match precedence), header, HTTP method, and
//! weighted backend selection.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// `gateway.networking.k8s.io/v1` `GatewayClass`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayClass {
    pub name: String,
    pub controller_name: String,
}

/// Listener configured on a `Gateway`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayListener {
    pub name: String,
    pub hostname: Option<String>,
    pub port: u16,
    #[serde(default = "default_http_protocol")]
    pub protocol: String,
}

fn default_http_protocol() -> String {
    "HTTP".to_string()
}

/// `gateway.networking.k8s.io/v1` `Gateway`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Gateway {
    pub name: String,
    pub namespace: String,
    pub gateway_class_name: String,
    #[serde(default)]
    pub listeners: Vec<GatewayListener>,
}

/// Parent `Gateway` reference on an `HTTPRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentReference {
    pub name: String,
    pub namespace: Option<String>,
    pub section_name: Option<String>,
}

/// Path match type for `HTTPRoute`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PathMatchType {
    Exact,
    #[default]
    PathPrefix,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpPathMatch {
    #[serde(rename = "type", default)]
    pub match_type: PathMatchType,
    #[serde(default = "default_root_path")]
    pub value: String,
}

fn default_root_path() -> String {
    "/".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpHeaderMatch {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteMatch {
    pub path: Option<HttpPathMatch>,
    #[serde(default)]
    pub headers: Vec<HttpHeaderMatch>,
    pub method: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpBackendRef {
    pub name: String,
    pub namespace: Option<String>,
    pub port: u16,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    1
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteRule {
    #[serde(default)]
    pub matches: Vec<HttpRouteMatch>,
    #[serde(default)]
    pub backend_refs: Vec<HttpBackendRef>,
}

/// `gateway.networking.k8s.io/v1` `HTTPRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRoute {
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub parent_refs: Vec<ParentReference>,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub rules: Vec<HttpRouteRule>,
}

/// Incoming HTTP request attributes evaluated by `GatewayRouter`.
#[derive(Debug, Clone)]
pub struct RouteRequest<'a> {
    pub host: &'a str,
    pub path: &'a str,
    pub method: &'a str,
    pub headers: &'a BTreeMap<String, String>,
}

/// Resolved backend target chosen by `GatewayRouter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBackend {
    pub route_namespace: String,
    pub route_name: String,
    pub service_namespace: String,
    pub service_name: String,
    pub port: u16,
}

/// In-memory Gateway API routing table with weighted backend selection.
#[derive(Debug, Default)]
pub struct GatewayRouter {
    classes: Vec<GatewayClass>,
    gateways: Vec<Gateway>,
    routes: Vec<HttpRoute>,
    rr_counter: AtomicU64,
}

impl GatewayRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_class(&mut self, class: GatewayClass) {
        if let Some(slot) = self.classes.iter_mut().find(|c| c.name == class.name) {
            *slot = class;
        } else {
            self.classes.push(class);
        }
    }

    pub fn upsert_gateway(&mut self, gw: Gateway) {
        if let Some(slot) = self
            .gateways
            .iter_mut()
            .find(|g| g.namespace == gw.namespace && g.name == gw.name)
        {
            *slot = gw;
        } else {
            self.gateways.push(gw);
        }
    }

    pub fn upsert_route(&mut self, route: HttpRoute) {
        if let Some(slot) = self
            .routes
            .iter_mut()
            .find(|r| r.namespace == route.namespace && r.name == route.name)
        {
            *slot = route;
        } else {
            self.routes.push(route);
        }
    }

    pub fn classes(&self) -> &[GatewayClass] {
        &self.classes
    }

    pub fn gateways(&self) -> &[Gateway] {
        &self.gateways
    }

    pub fn routes(&self) -> &[HttpRoute] {
        &self.routes
    }

    /// Resolves the highest-precedence `HTTPRoute` rule for `req` and selects a weighted backend.
    ///
    /// Precedence follows Gateway API specification:
    /// 1. Exact path match over `PathPrefix`
    /// 2. Longest path value
    /// 3. Most header matches
    /// 4. Explicit method match
    pub fn resolve(&self, req: &RouteRequest<'_>) -> Option<ResolvedBackend> {
        let host = strip_port(req.host);
        type MatchScore = (u8, usize, usize, u8);
        let mut best: Option<(MatchScore, &HttpRoute, &HttpRouteRule)> = None;

        for route in &self.routes {
            if !route.hostnames.is_empty()
                && !route.hostnames.iter().any(|h| hostname_matches(h, host))
            {
                continue;
            }
            for rule in &route.rules {
                if rule.backend_refs.is_empty() {
                    continue;
                }
                let matches = if rule.matches.is_empty() {
                    vec![HttpRouteMatch::default()]
                } else {
                    rule.matches.clone()
                };
                for m in &matches {
                    if let Some(score) = score_match(m, req) {
                        let replace = match &best {
                            None => true,
                            Some((best_score, _, _)) => score > *best_score,
                        };
                        if replace {
                            best = Some((score, route, rule));
                        }
                    }
                }
            }
        }

        let (_, route, rule) = best?;
        let backend = pick_weighted_backend(&rule.backend_refs, &self.rr_counter)?;
        Some(ResolvedBackend {
            route_namespace: route.namespace.clone(),
            route_name: route.name.clone(),
            service_namespace: backend
                .namespace
                .clone()
                .unwrap_or_else(|| route.namespace.clone()),
            service_name: backend.name.clone(),
            port: backend.port,
        })
    }
}

fn strip_port(host: &str) -> &str {
    host.split(':').next().unwrap_or(host)
}

fn hostname_matches(pattern: &str, host: &str) -> bool {
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let host_lower = host.to_ascii_lowercase();
        let suffix_lower = suffix.to_ascii_lowercase();
        if let Some(prefix) = host_lower.strip_suffix(&suffix_lower) {
            return prefix.ends_with('.') && prefix.len() > 1;
        }
    }
    false
}

fn score_match(m: &HttpRouteMatch, req: &RouteRequest<'_>) -> Option<(u8, usize, usize, u8)> {
    let (exact_flag, path_len) = match &m.path {
        None => (0u8, 1usize),
        Some(pm) => match pm.match_type {
            PathMatchType::Exact => {
                if req.path != pm.value {
                    return None;
                }
                (1u8, pm.value.len())
            }
            PathMatchType::PathPrefix => {
                if !path_prefix_matches(&pm.value, req.path) {
                    return None;
                }
                (0u8, pm.value.len())
            }
        },
    };

    if let Some(ref expected_method) = m.method
        && !expected_method.eq_ignore_ascii_case(req.method)
    {
        return None;
    }

    for hm in &m.headers {
        let found = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&hm.name))
            .is_some_and(|(_, v)| v == &hm.value);
        if !found {
            return None;
        }
    }

    let method_flag = u8::from(m.method.is_some());
    Some((exact_flag, path_len, m.headers.len(), method_flag))
}

fn path_prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    let clean_prefix = prefix.trim_end_matches('/');
    if path == clean_prefix {
        return true;
    }
    path.strip_prefix(clean_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn pick_weighted_backend<'a>(
    backends: &'a [HttpBackendRef],
    counter: &AtomicU64,
) -> Option<&'a HttpBackendRef> {
    let total_weight: u64 = backends.iter().map(|b| u64::from(b.weight)).sum();
    if total_weight == 0 {
        return None;
    }
    let mut ticket = counter.fetch_add(1, Ordering::Relaxed) % total_weight;
    for b in backends {
        let w = u64::from(b.weight);
        if w == 0 {
            continue;
        }
        if ticket < w {
            return Some(b);
        }
        ticket -= w;
    }
    backends.iter().find(|b| b.weight > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_wildcard_host_longest_prefix_headers_and_weights() {
        let mut router = GatewayRouter::new();
        router.upsert_class(GatewayClass {
            name: "tachyk".to_string(),
            controller_name: "tachyk.dev/gateway-controller".to_string(),
        });
        router.upsert_gateway(Gateway {
            name: "edge".to_string(),
            namespace: "prod".to_string(),
            gateway_class_name: "tachyk".to_string(),
            listeners: vec![GatewayListener {
                name: "http".to_string(),
                hostname: Some("*.example.com".to_string()),
                port: 80,
                protocol: "HTTP".to_string(),
            }],
        });
        router.upsert_route(HttpRoute {
            name: "api-route".to_string(),
            namespace: "prod".to_string(),
            parent_refs: vec![ParentReference {
                name: "edge".to_string(),
                namespace: None,
                section_name: Some("http".to_string()),
            }],
            hostnames: vec!["*.example.com".to_string()],
            rules: vec![
                HttpRouteRule {
                    matches: vec![HttpRouteMatch {
                        path: Some(HttpPathMatch {
                            match_type: PathMatchType::PathPrefix,
                            value: "/api".to_string(),
                        }),
                        headers: vec![],
                        method: None,
                    }],
                    backend_refs: vec![
                        HttpBackendRef {
                            name: "api-v1".to_string(),
                            namespace: None,
                            port: 8080,
                            weight: 3,
                        },
                        HttpBackendRef {
                            name: "api-v2".to_string(),
                            namespace: None,
                            port: 8080,
                            weight: 1,
                        },
                    ],
                },
                HttpRouteRule {
                    matches: vec![HttpRouteMatch {
                        path: Some(HttpPathMatch {
                            match_type: PathMatchType::PathPrefix,
                            value: "/api/canary".to_string(),
                        }),
                        headers: vec![HttpHeaderMatch {
                            name: "x-canary".to_string(),
                            value: "true".to_string(),
                        }],
                        method: Some("GET".to_string()),
                    }],
                    backend_refs: vec![HttpBackendRef {
                        name: "canary-svc".to_string(),
                        namespace: None,
                        port: 9090,
                        weight: 1,
                    }],
                },
            ],
        });

        let mut canary_headers = BTreeMap::new();
        canary_headers.insert("X-Canary".to_string(), "true".to_string());
        let canary = router
            .resolve(&RouteRequest {
                host: "app.example.com:80",
                path: "/api/canary/status",
                method: "GET",
                headers: &canary_headers,
            })
            .unwrap();
        assert_eq!(canary.service_name, "canary-svc");
        assert_eq!(canary.port, 9090);

        let empty_headers = BTreeMap::new();
        let mut v1_hits = 0;
        let mut v2_hits = 0;
        for _ in 0..8 {
            let target = router
                .resolve(&RouteRequest {
                    host: "app.example.com",
                    path: "/api/items",
                    method: "GET",
                    headers: &empty_headers,
                })
                .unwrap();
            if target.service_name == "api-v1" {
                v1_hits += 1;
            } else if target.service_name == "api-v2" {
                v2_hits += 1;
            }
        }
        assert_eq!(v1_hits, 6);
        assert_eq!(v2_hits, 2);

        // Non-matching hostname
        assert!(
            router
                .resolve(&RouteRequest {
                    host: "other.org",
                    path: "/api/items",
                    method: "GET",
                    headers: &empty_headers,
                })
                .is_none()
        );
    }
}
