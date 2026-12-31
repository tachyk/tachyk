//! Kubernetes Gateway API (`gateway.networking.k8s.io/v1`) models, store loader,
//! status reconciliation, and HTTP/TLS/gRPC routing engine.
//!
//! Supports `GatewayClass`, `Gateway`, `HTTPRoute`, `TLSRoute`, and `GRPCRoute` with:
//! - exact and wildcard (`*.example.com`) hostname matching,
//! - path matching (`Exact`, `PathPrefix`, and bounded ReDoS-safe `RegularExpression`),
//! - header and query parameter matching,
//! - weighted backend traffic splitting,
//! - request/response header modifiers, HTTP->HTTPS redirects, URL rewrites,
//! - per-route timeouts, and
//! - live loading from `tachyk_store::Store`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tachyk_store::Store;

/// Store key prefixes for Gateway API v1 resources stored by the Kubernetes API shim.
pub const K8S_GATEWAY_CLASSES_PREFIX: &[u8] = b"k8s/gateway.networking.k8s.io/v1/gatewayclasses/";
pub const K8S_GATEWAYS_PREFIX: &[u8] = b"k8s/gateway.networking.k8s.io/v1/gateways/";
pub const K8S_HTTP_ROUTES_PREFIX: &[u8] = b"k8s/gateway.networking.k8s.io/v1/httproutes/";
pub const K8S_TLS_ROUTES_PREFIX: &[u8] = b"k8s/gateway.networking.k8s.io/v1/tlsroutes/";
pub const K8S_GRPC_ROUTES_PREFIX: &[u8] = b"k8s/gateway.networking.k8s.io/v1/grpcroutes/";
pub const K8S_REFERENCE_GRANTS_V1_PREFIX: &[u8] =
    b"k8s/gateway.networking.k8s.io/v1/referencegrants/";
pub const K8S_REFERENCE_GRANTS_V1BETA1_PREFIX: &[u8] =
    b"k8s/gateway.networking.k8s.io/v1beta1/referencegrants/";

/// Default controller name for tachyk's built-in Gateway API implementation.
pub const TACHYK_GATEWAY_CONTROLLER: &str = "tachyk.dev/gateway-controller";

/// `gateway.networking.k8s.io/v1` `GatewayClass`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayClass {
    pub name: String,
    pub controller_name: String,
}

/// Reference to a Kubernetes `Secret` holding TLS key material (`tls.crt` / `tls.key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretObjectReference {
    pub name: String,
    pub namespace: Option<String>,
}

/// TLS configuration attached to a `GatewayListener`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayTlsConfig {
    /// `Terminate` (default) or `Passthrough`.
    #[serde(default = "default_tls_mode")]
    pub mode: String,
    #[serde(default)]
    pub certificate_refs: Vec<SecretObjectReference>,
}

fn default_tls_mode() -> String {
    "Terminate".to_string()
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
    #[serde(default)]
    pub tls: Option<GatewayTlsConfig>,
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

/// Parent `Gateway` reference on a Route resource.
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
    RegularExpression,
}

/// Header or query parameter match type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ValueMatchType {
    #[default]
    Exact,
    RegularExpression,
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
    #[serde(rename = "type", default)]
    pub match_type: ValueMatchType,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpQueryParamMatch {
    #[serde(rename = "type", default)]
    pub match_type: ValueMatchType,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteMatch {
    pub path: Option<HttpPathMatch>,
    #[serde(default)]
    pub headers: Vec<HttpHeaderMatch>,
    #[serde(default)]
    pub query_params: Vec<HttpQueryParamMatch>,
    pub method: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpHeaderFilter {
    #[serde(default)]
    pub set: Vec<HttpHeader>,
    #[serde(default)]
    pub add: Vec<HttpHeader>,
    #[serde(default)]
    pub remove: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpPathModifier {
    #[serde(rename = "type")]
    pub modifier_type: String,
    pub replace_full_path: Option<String>,
    pub replace_prefix_match: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestRedirectFilter {
    pub scheme: Option<String>,
    pub hostname: Option<String>,
    pub path: Option<HttpPathModifier>,
    pub port: Option<u16>,
    pub status_code: Option<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpUrlRewriteFilter {
    pub hostname: Option<String>,
    pub path: Option<HttpPathModifier>,
}

/// Filter applied to a matched `HTTPRouteRule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum HttpRouteFilter {
    RequestHeaderModifier {
        #[serde(rename = "requestHeaderModifier", default)]
        request_header_modifier: HttpHeaderFilter,
    },
    ResponseHeaderModifier {
        #[serde(rename = "responseHeaderModifier", default)]
        response_header_modifier: HttpHeaderFilter,
    },
    RequestRedirect {
        #[serde(rename = "requestRedirect", default)]
        request_redirect: HttpRequestRedirectFilter,
    },
    URLRewrite {
        #[serde(rename = "urlRewrite", default)]
        url_rewrite: HttpUrlRewriteFilter,
    },
}

/// Per-rule timeout configuration for `HTTPRoute`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteTimeouts {
    /// End-to-end request timeout in milliseconds.
    pub request_ms: Option<u64>,
    /// Backend round-trip timeout in milliseconds.
    pub backend_request_ms: Option<u64>,
}

impl HttpRouteTimeouts {
    pub fn request_duration(&self) -> Option<Duration> {
        self.request_ms.map(Duration::from_millis)
    }

    pub fn backend_request_duration(&self) -> Option<Duration> {
        self.backend_request_ms.map(Duration::from_millis)
    }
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
    pub filters: Vec<HttpRouteFilter>,
    #[serde(default)]
    pub backend_refs: Vec<HttpBackendRef>,
    #[serde(default)]
    pub timeouts: Option<HttpRouteTimeouts>,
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

/// `gateway.networking.k8s.io/v1` `TLSRouteRule`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsRouteRule {
    #[serde(default)]
    pub backend_refs: Vec<HttpBackendRef>,
}

/// `gateway.networking.k8s.io/v1` `TLSRoute` for SNI-based TLS passthrough/routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsRoute {
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub parent_refs: Vec<ParentReference>,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub rules: Vec<TlsRouteRule>,
}

/// Method match for `GRPCRoute`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcMethodMatch {
    #[serde(rename = "type", default)]
    pub match_type: ValueMatchType,
    pub service: Option<String>,
    pub method: Option<String>,
}

/// Match rule for `GRPCRoute`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRouteMatch {
    pub method: Option<GrpcMethodMatch>,
    #[serde(default)]
    pub headers: Vec<HttpHeaderMatch>,
}

/// Rule for `GRPCRoute`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRouteRule {
    #[serde(default)]
    pub matches: Vec<GrpcRouteMatch>,
    #[serde(default)]
    pub filters: Vec<HttpRouteFilter>,
    #[serde(default)]
    pub backend_refs: Vec<HttpBackendRef>,
}

/// `gateway.networking.k8s.io/v1` `GRPCRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRoute {
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub parent_refs: Vec<ParentReference>,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub rules: Vec<GrpcRouteRule>,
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
    pub filters: Vec<HttpRouteFilter>,
    pub timeouts: Option<HttpRouteTimeouts>,
    pub matched_prefix: Option<String>,
}

/// Resolved action for an incoming HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    Forward(ResolvedBackend),
    Redirect {
        route_namespace: String,
        route_name: String,
        redirect: HttpRequestRedirectFilter,
        filters: Vec<HttpRouteFilter>,
    },
}

/// Source selector in a Gateway API `ReferenceGrant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceGrantFrom {
    pub group: String,
    pub kind: String,
    pub namespace: String,
}

/// Target selector in a Gateway API `ReferenceGrant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceGrantTo {
    pub group: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Gateway API `ReferenceGrant` authorizing cross-namespace backend references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceGrant {
    pub namespace: String,
    pub name: String,
    pub from: Vec<ReferenceGrantFrom>,
    pub to: Vec<ReferenceGrantTo>,
}

/// In-memory Gateway API routing table with weighted backend selection.
#[derive(Debug, Default)]
pub struct GatewayRouter {
    classes: Vec<GatewayClass>,
    gateways: Vec<Gateway>,
    routes: Vec<HttpRoute>,
    tls_routes: Vec<TlsRoute>,
    grpc_routes: Vec<GrpcRoute>,
    reference_grants: Vec<ReferenceGrant>,
    rr_counter: AtomicU64,
}

impl GatewayRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.classes.clear();
        self.gateways.clear();
        self.routes.clear();
        self.tls_routes.clear();
        self.grpc_routes.clear();
        self.reference_grants.clear();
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

    pub fn upsert_tls_route(&mut self, route: TlsRoute) {
        if let Some(slot) = self
            .tls_routes
            .iter_mut()
            .find(|r| r.namespace == route.namespace && r.name == route.name)
        {
            *slot = route;
        } else {
            self.tls_routes.push(route);
        }
    }

    pub fn upsert_grpc_route(&mut self, route: GrpcRoute) {
        if let Some(slot) = self
            .grpc_routes
            .iter_mut()
            .find(|r| r.namespace == route.namespace && r.name == route.name)
        {
            *slot = route;
        } else {
            self.grpc_routes.push(route);
        }
    }

    pub fn upsert_reference_grant(&mut self, grant: ReferenceGrant) {
        if let Some(slot) = self
            .reference_grants
            .iter_mut()
            .find(|g| g.namespace == grant.namespace && g.name == grant.name)
        {
            *slot = grant;
        } else {
            self.reference_grants.push(grant);
        }
    }

    pub fn reference_grants(&self) -> &[ReferenceGrant] {
        &self.reference_grants
    }

    /// Returns true if `from_kind` in `from_namespace` is permitted to reference
    /// `Service/{to_name}` in `to_namespace` (same-namespace always allowed;
    /// cross-namespace requires an explicit `ReferenceGrant` in `to_namespace`).
    pub fn is_cross_namespace_service_allowed(
        &self,
        from_kind: &str,
        from_namespace: &str,
        to_namespace: &str,
        to_name: &str,
    ) -> bool {
        if from_namespace == to_namespace {
            return true;
        }
        self.reference_grants.iter().any(|g| {
            g.namespace == to_namespace
                && g.from.iter().any(|f| {
                    f.namespace == from_namespace
                        && f.kind == from_kind
                        && (f.group.is_empty() || f.group == "gateway.networking.k8s.io")
                })
                && g.to.iter().any(|t| {
                    (t.group.is_empty() || t.group == "core")
                        && t.kind == "Service"
                        && t.name.as_deref().is_none_or(|n| n == to_name)
                })
        })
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

    pub fn tls_routes(&self) -> &[TlsRoute] {
        &self.tls_routes
    }

    pub fn grpc_routes(&self) -> &[GrpcRoute] {
        &self.grpc_routes
    }

    /// Collects all unique concrete (non-wildcard) HTTPS hostnames declared on `Gateway` listeners.
    pub fn https_hostnames(&self) -> Vec<String> {
        let mut out = Vec::new();
        for gw in &self.gateways {
            for listener in &gw.listeners {
                if listener.protocol.eq_ignore_ascii_case("HTTPS")
                    && let Some(ref host) = listener.hostname
                {
                    let h = host.trim().to_ascii_lowercase();
                    if !h.is_empty() && !h.contains('*') && !out.contains(&h) {
                        out.push(h);
                    }
                }
            }
        }
        out
    }

    /// Reloads all Gateway API v1 resources (`GatewayClass`, `Gateway`, `HTTPRoute`,
    /// `TLSRoute`, `GRPCRoute`) from `tachyk_store::Store`.
    pub fn load_from_store(&mut self, store: &Store) {
        self.clear();

        for entry in store.list_prefix(K8S_GATEWAY_CLASSES_PREFIX) {
            if let Ok(v) = serde_json::from_slice::<Value>(&entry.value)
                && let Some(gc) = parse_k8s_gateway_class(&v)
            {
                self.upsert_class(gc);
            }
        }
        for entry in store.list_prefix(K8S_GATEWAYS_PREFIX) {
            if let Ok(v) = serde_json::from_slice::<Value>(&entry.value)
                && let Some(gw) = parse_k8s_gateway(&v)
            {
                self.upsert_gateway(gw);
            }
        }
        for prefix in [
            K8S_REFERENCE_GRANTS_V1_PREFIX,
            K8S_REFERENCE_GRANTS_V1BETA1_PREFIX,
        ] {
            for entry in store.list_prefix(prefix) {
                if let Ok(v) = serde_json::from_slice::<Value>(&entry.value)
                    && let Some(mut grant) = parse_k8s_reference_grant(&v)
                    && let Some((namespace, name)) = entry
                        .key
                        .strip_prefix(prefix)
                        .and_then(|rest| std::str::from_utf8(rest).ok())
                        .and_then(|rest| rest.split_once('/'))
                {
                    // Use the namespace and name under which the object was stored.
                    grant.namespace = namespace.to_string();
                    grant.name = name.to_string();
                    self.upsert_reference_grant(grant);
                }
            }
        }
        for entry in store.list_prefix(K8S_HTTP_ROUTES_PREFIX) {
            if let Ok(v) = serde_json::from_slice::<Value>(&entry.value)
                && let Some(route) = parse_k8s_http_route(&v)
            {
                self.upsert_route(route);
            }
        }
        for entry in store.list_prefix(K8S_TLS_ROUTES_PREFIX) {
            if let Ok(v) = serde_json::from_slice::<Value>(&entry.value)
                && let Some(route) = parse_k8s_tls_route(&v)
            {
                self.upsert_tls_route(route);
            }
        }
        for entry in store.list_prefix(K8S_GRPC_ROUTES_PREFIX) {
            if let Ok(v) = serde_json::from_slice::<Value>(&entry.value)
                && let Some(route) = parse_k8s_grpc_route(&v)
            {
                self.upsert_grpc_route(route);
            }
        }
    }

    /// Resolves the highest-precedence `HTTPRoute` rule for `req` and selects a weighted backend.
    ///
    /// Precedence follows the Gateway API specification:
    /// 1. Exact path match over `PathPrefix` and `RegularExpression`
    /// 2. Longest path value
    /// 3. Most header matches
    /// 4. Most query parameter matches
    /// 5. Explicit method match
    pub fn resolve(&self, req: &RouteRequest<'_>) -> Option<ResolvedBackend> {
        match self.resolve_action(req)? {
            RouteAction::Forward(backend) => Some(backend),
            RouteAction::Redirect { .. } => None,
        }
    }

    /// Resolves the highest-precedence `HTTPRoute` action (either `Forward` or `Redirect`).
    pub fn resolve_action(&self, req: &RouteRequest<'_>) -> Option<RouteAction> {
        let host = strip_port(req.host);
        let (path_only, query_str) = split_path_and_query(req.path);
        let query_params = parse_query_params(query_str);

        type MatchScore = (u8, usize, usize, usize, u8);
        let mut best: Option<(MatchScore, &HttpRoute, &HttpRouteRule, Option<String>)> = None;

        for route in &self.routes {
            if !route.hostnames.is_empty()
                && !route.hostnames.iter().any(|h| hostname_matches(h, host))
            {
                continue;
            }
            for rule in &route.rules {
                let has_redirect = rule
                    .filters
                    .iter()
                    .any(|f| matches!(f, HttpRouteFilter::RequestRedirect { .. }));
                if rule.backend_refs.is_empty() && !has_redirect {
                    continue;
                }
                let default_matches;
                let matches: &[HttpRouteMatch] = if rule.matches.is_empty() {
                    default_matches = [HttpRouteMatch::default()];
                    &default_matches
                } else {
                    &rule.matches
                };
                for m in matches {
                    if let Some(score) = score_match(m, path_only, &query_params, req) {
                        let replace = match &best {
                            None => true,
                            Some((best_score, _, _, _)) => score > *best_score,
                        };
                        if replace {
                            let matched_prefix = m.path.as_ref().and_then(|pm| {
                                if pm.match_type == PathMatchType::PathPrefix {
                                    Some(pm.value.clone())
                                } else {
                                    None
                                }
                            });
                            best = Some((score, route, rule, matched_prefix));
                        }
                    }
                }
            }
        }

        let (_, route, rule, matched_prefix) = best?;

        if let Some(HttpRouteFilter::RequestRedirect { request_redirect }) = rule
            .filters
            .iter()
            .find(|f| matches!(f, HttpRouteFilter::RequestRedirect { .. }))
        {
            return Some(RouteAction::Redirect {
                route_namespace: route.namespace.clone(),
                route_name: route.name.clone(),
                redirect: request_redirect.clone(),
                filters: rule.filters.clone(),
            });
        }

        let backend = pick_weighted_backend(&rule.backend_refs, &self.rr_counter)?;
        let service_namespace = backend
            .namespace
            .clone()
            .unwrap_or_else(|| route.namespace.clone());
        if !self.is_cross_namespace_service_allowed(
            "HTTPRoute",
            &route.namespace,
            &service_namespace,
            &backend.name,
        ) {
            return None;
        }
        Some(RouteAction::Forward(ResolvedBackend {
            route_namespace: route.namespace.clone(),
            route_name: route.name.clone(),
            service_namespace,
            service_name: backend.name.clone(),
            port: backend.port,
            filters: rule.filters.clone(),
            timeouts: rule.timeouts.clone(),
            matched_prefix,
        }))
    }

    /// Resolves a `TLSRoute` backend by TLS ClientHello SNI hostname.
    pub fn resolve_tls(&self, sni_host: &str) -> Option<ResolvedBackend> {
        let host = strip_port(sni_host);
        for route in &self.tls_routes {
            if !route.hostnames.is_empty()
                && !route.hostnames.iter().any(|h| hostname_matches(h, host))
            {
                continue;
            }
            for rule in &route.rules {
                if let Some(backend) = pick_weighted_backend(&rule.backend_refs, &self.rr_counter) {
                    let service_namespace = backend
                        .namespace
                        .clone()
                        .unwrap_or_else(|| route.namespace.clone());
                    if !self.is_cross_namespace_service_allowed(
                        "TLSRoute",
                        &route.namespace,
                        &service_namespace,
                        &backend.name,
                    ) {
                        return None;
                    }
                    return Some(ResolvedBackend {
                        route_namespace: route.namespace.clone(),
                        route_name: route.name.clone(),
                        service_namespace,
                        service_name: backend.name.clone(),
                        port: backend.port,
                        filters: Vec::new(),
                        timeouts: None,
                        matched_prefix: None,
                    });
                }
            }
        }
        None
    }

    /// Resolves a `GRPCRoute` backend for a gRPC HTTP/2 request (`/{service}/{method}`).
    pub fn resolve_grpc(
        &self,
        host: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
    ) -> Option<ResolvedBackend> {
        let host = strip_port(host);
        let (path_only, _) = split_path_and_query(path);
        let trimmed = path_only.trim_start_matches('/');
        let (req_service, req_method) = trimmed.split_once('/').unwrap_or((trimmed, ""));

        type GrpcScore = (u8, u8, usize);
        let mut best: Option<(GrpcScore, &GrpcRoute, &GrpcRouteRule)> = None;

        for route in &self.grpc_routes {
            if !route.hostnames.is_empty()
                && !route.hostnames.iter().any(|h| hostname_matches(h, host))
            {
                continue;
            }
            for rule in &route.rules {
                if rule.backend_refs.is_empty() {
                    continue;
                }
                let default_matches;
                let matches: &[GrpcRouteMatch] = if rule.matches.is_empty() {
                    default_matches = [GrpcRouteMatch::default()];
                    &default_matches
                } else {
                    &rule.matches
                };
                for m in matches {
                    if let Some(score) = score_grpc_match(m, req_service, req_method, headers) {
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
        let service_namespace = backend
            .namespace
            .clone()
            .unwrap_or_else(|| route.namespace.clone());
        if !self.is_cross_namespace_service_allowed(
            "GRPCRoute",
            &route.namespace,
            &service_namespace,
            &backend.name,
        ) {
            return None;
        }
        Some(ResolvedBackend {
            route_namespace: route.namespace.clone(),
            route_name: route.name.clone(),
            service_namespace,
            service_name: backend.name.clone(),
            port: backend.port,
            filters: rule.filters.clone(),
            timeouts: None,
            matched_prefix: None,
        })
    }
}

/// Reconciles `status.conditions` on `GatewayClass`, `Gateway`, and `HTTPRoute` resources in `store`.
pub fn reconcile_gateway_status(store: &Store, programmed_address: Option<&str>) -> usize {
    let mut updated = 0usize;

    for entry in store.list_prefix(K8S_GATEWAY_CLASSES_PREFIX) {
        let Ok(mut obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        if obj.pointer("/spec/controllerName").and_then(Value::as_str)
            != Some(TACHYK_GATEWAY_CONTROLLER)
        {
            continue;
        }
        let already_accepted = obj
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|c| {
                    c.get("type").and_then(Value::as_str) == Some("Accepted")
                        && c.get("status").and_then(Value::as_str) == Some("True")
                })
            });
        if already_accepted {
            continue;
        }
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "status".to_string(),
                serde_json::json!({
                    "conditions": [{
                        "type": "Accepted",
                        "status": "True",
                        "reason": "Accepted",
                        "message": "GatewayClass accepted by tachyk gateway controller"
                    }]
                }),
            );
            if let Ok(bytes) = serde_json::to_vec(&obj) {
                let _ = store.put(entry.key.clone(), bytes);
                updated += 1;
            }
        }
    }

    for entry in store.list_prefix(K8S_GATEWAYS_PREFIX) {
        let Ok(mut obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let already_programmed = obj
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|c| {
                    c.get("type").and_then(Value::as_str) == Some("Programmed")
                        && c.get("status").and_then(Value::as_str) == Some("True")
                })
            });
        if already_programmed {
            continue;
        }
        let mut status = serde_json::json!({
            "conditions": [
                {
                    "type": "Accepted",
                    "status": "True",
                    "reason": "Accepted",
                    "message": "Gateway accepted by tachyk gateway controller"
                },
                {
                    "type": "Programmed",
                    "status": "True",
                    "reason": "Programmed",
                    "message": "Gateway listeners programmed on tachyk L7 proxy"
                }
            ]
        });
        if let Some(addr) = programmed_address {
            status["addresses"] = serde_json::json!([{
                "type": "IPAddress",
                "value": addr
            }]);
        }
        if let Some(map) = obj.as_object_mut() {
            map.insert("status".to_string(), status);
            if let Ok(bytes) = serde_json::to_vec(&obj) {
                let _ = store.put(entry.key.clone(), bytes);
                updated += 1;
            }
        }
    }

    for entry in store.list_prefix(K8S_HTTP_ROUTES_PREFIX) {
        let Ok(mut obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let already_accepted = obj
            .pointer("/status/parents")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty());
        if already_accepted {
            continue;
        }
        let parents: Vec<Value> = obj
            .pointer("/spec/parentRefs")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|pr| {
                serde_json::json!({
                    "parentRef": pr,
                    "controllerName": TACHYK_GATEWAY_CONTROLLER,
                    "conditions": [
                        {
                            "type": "Accepted",
                            "status": "True",
                            "reason": "Accepted",
                            "message": "Route accepted by tachyk gateway controller"
                        },
                        {
                            "type": "ResolvedRefs",
                            "status": "True",
                            "reason": "ResolvedRefs",
                            "message": "All backend references resolved"
                        }
                    ]
                })
            })
            .collect();
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "status".to_string(),
                serde_json::json!({ "parents": parents }),
            );
            if let Ok(bytes) = serde_json::to_vec(&obj) {
                let _ = store.put(entry.key.clone(), bytes);
                updated += 1;
            }
        }
    }

    updated
}

/// Checks whether a hostname matches an exact or single-level wildcard pattern (`*.example.com`).
pub fn hostname_matches(pattern: &str, host: &str) -> bool {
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

fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host)
    } else {
        host.split(':').next().unwrap_or(host)
    }
}

fn split_path_and_query(raw: &str) -> (&str, &str) {
    raw.split_once('?').unwrap_or((raw, ""))
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if query.is_empty() {
        return map;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.entry(k.to_string()).or_insert_with(|| v.to_string());
    }
    map
}

fn value_matches(match_type: ValueMatchType, pattern: &str, actual: &str) -> bool {
    match match_type {
        ValueMatchType::Exact => actual == pattern,
        ValueMatchType::RegularExpression => regex_full_match(pattern, actual),
    }
}

fn score_match(
    m: &HttpRouteMatch,
    path_only: &str,
    query_params: &BTreeMap<String, String>,
    req: &RouteRequest<'_>,
) -> Option<(u8, usize, usize, usize, u8)> {
    let (path_rank, path_len) = match &m.path {
        None => (0u8, 1usize),
        Some(pm) => match pm.match_type {
            PathMatchType::Exact => {
                if path_only != pm.value {
                    return None;
                }
                (2u8, pm.value.len())
            }
            PathMatchType::PathPrefix => {
                if !path_prefix_matches(&pm.value, path_only) {
                    return None;
                }
                (1u8, pm.value.len())
            }
            PathMatchType::RegularExpression => {
                if !regex_full_match(&pm.value, path_only) {
                    return None;
                }
                (1u8, pm.value.len())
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
            .is_some_and(|(_, v)| value_matches(hm.match_type, &hm.value, v));
        if !found {
            return None;
        }
    }

    for qm in &m.query_params {
        let found = query_params
            .get(&qm.name)
            .is_some_and(|v| value_matches(qm.match_type, &qm.value, v));
        if !found {
            return None;
        }
    }

    let method_flag = u8::from(m.method.is_some());
    Some((
        path_rank,
        path_len,
        m.headers.len(),
        m.query_params.len(),
        method_flag,
    ))
}

fn score_grpc_match(
    m: &GrpcRouteMatch,
    req_service: &str,
    req_method: &str,
    headers: &BTreeMap<String, String>,
) -> Option<(u8, u8, usize)> {
    let (svc_flag, method_flag) = match &m.method {
        None => (0u8, 0u8),
        Some(mm) => {
            let sf = if let Some(ref expected_svc) = mm.service {
                if !value_matches(mm.match_type, expected_svc, req_service) {
                    return None;
                }
                1u8
            } else {
                0u8
            };
            let mf = if let Some(ref expected_method) = mm.method {
                if !value_matches(mm.match_type, expected_method, req_method) {
                    return None;
                }
                1u8
            } else {
                0u8
            };
            (sf, mf)
        }
    };

    for hm in &m.headers {
        let found = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&hm.name))
            .is_some_and(|(_, v)| value_matches(hm.match_type, &hm.value, v));
        if !found {
            return None;
        }
    }

    Some((svc_flag, method_flag, m.headers.len()))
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

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn pick_weighted_backend<'a>(
    backends: &'a [HttpBackendRef],
    counter: &AtomicU64,
) -> Option<&'a HttpBackendRef> {
    let mut g = 0u64;
    for b in backends {
        if b.weight > 0 {
            g = gcd_u64(g, u64::from(b.weight));
        }
    }
    if g == 0 {
        return None;
    }
    let total_weight: u64 = backends.iter().map(|b| u64::from(b.weight) / g).sum();
    if total_weight == 0 {
        return None;
    }
    let mut ticket = counter.fetch_add(1, Ordering::Relaxed) % total_weight;
    for b in backends {
        let w = u64::from(b.weight) / g;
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

// ---------------------------------------------------------------------------
// Kubernetes JSON -> Gateway API model parsers
// ---------------------------------------------------------------------------

fn parse_k8s_gateway_class(v: &Value) -> Option<GatewayClass> {
    let name = v.pointer("/metadata/name")?.as_str()?.to_string();
    let controller_name = v
        .pointer("/spec/controllerName")
        .and_then(Value::as_str)
        .unwrap_or(TACHYK_GATEWAY_CONTROLLER)
        .to_string();
    Some(GatewayClass {
        name,
        controller_name,
    })
}

fn parse_k8s_gateway(v: &Value) -> Option<Gateway> {
    let name = v.pointer("/metadata/name")?.as_str()?.to_string();
    let namespace = v
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let gateway_class_name = v
        .pointer("/spec/gatewayClassName")
        .and_then(Value::as_str)
        .unwrap_or("tachyk")
        .to_string();
    let listeners = v
        .pointer("/spec/listeners")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|l| {
                    let lname = l.get("name")?.as_str()?.to_string();
                    let port = l.get("port")?.as_u64()? as u16;
                    let protocol = l
                        .get("protocol")
                        .and_then(Value::as_str)
                        .unwrap_or("HTTP")
                        .to_string();
                    let hostname = l.get("hostname").and_then(Value::as_str).map(String::from);
                    let tls = l.get("tls").map(|t| {
                        let mode = t
                            .get("mode")
                            .and_then(Value::as_str)
                            .unwrap_or("Terminate")
                            .to_string();
                        let certificate_refs = t
                            .get("certificateRefs")
                            .and_then(Value::as_array)
                            .map(|refs| {
                                refs.iter()
                                    .filter_map(|r| {
                                        Some(SecretObjectReference {
                                            name: r.get("name")?.as_str()?.to_string(),
                                            namespace: r
                                                .get("namespace")
                                                .and_then(Value::as_str)
                                                .map(String::from),
                                        })
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        GatewayTlsConfig {
                            mode,
                            certificate_refs,
                        }
                    });
                    Some(GatewayListener {
                        name: lname,
                        hostname,
                        port,
                        protocol,
                        tls,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Some(Gateway {
        name,
        namespace,
        gateway_class_name,
        listeners,
    })
}

fn parse_parent_refs(spec: &Value) -> Vec<ParentReference> {
    spec.get("parentRefs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    Some(ParentReference {
                        name: p.get("name")?.as_str()?.to_string(),
                        namespace: p.get("namespace").and_then(Value::as_str).map(String::from),
                        section_name: p
                            .get("sectionName")
                            .and_then(Value::as_str)
                            .map(String::from),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_hostnames(spec: &Value) -> Vec<String> {
    spec.get("hostnames")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_backend_refs(rule: &Value) -> Vec<HttpBackendRef> {
    rule.get("backendRefs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|b| {
                    Some(HttpBackendRef {
                        name: b.get("name")?.as_str()?.to_string(),
                        namespace: b.get("namespace").and_then(Value::as_str).map(String::from),
                        port: b.get("port").and_then(Value::as_u64).unwrap_or(80) as u16,
                        weight: b.get("weight").and_then(Value::as_u64).unwrap_or(1) as u32,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_value_match_type(v: Option<&str>) -> ValueMatchType {
    match v {
        Some("RegularExpression") => ValueMatchType::RegularExpression,
        _ => ValueMatchType::Exact,
    }
}

fn parse_header_matches(m: &Value) -> Vec<HttpHeaderMatch> {
    m.get("headers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|h| {
                    Some(HttpHeaderMatch {
                        match_type: parse_value_match_type(h.get("type").and_then(Value::as_str)),
                        name: h.get("name")?.as_str()?.to_string(),
                        value: h.get("value")?.as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_filters(rule: &Value) -> Vec<HttpRouteFilter> {
    rule.get("filters")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| serde_json::from_value::<HttpRouteFilter>(f.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_k8s_duration_ms(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(ms) = s.strip_suffix("ms") {
        return ms.parse::<u64>().ok();
    }
    if let Some(secs) = s.strip_suffix('s') {
        return secs.parse::<u64>().ok().map(|v| v * 1_000);
    }
    if let Some(mins) = s.strip_suffix('m') {
        return mins.parse::<u64>().ok().map(|v| v * 60_000);
    }
    s.parse::<u64>().ok()
}

fn parse_k8s_http_route(v: &Value) -> Option<HttpRoute> {
    let name = v.pointer("/metadata/name")?.as_str()?.to_string();
    let namespace = v
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let spec = v.get("spec")?;
    let parent_refs = parse_parent_refs(spec);
    let hostnames = parse_hostnames(spec);

    let rules = spec
        .get("rules")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    let matches = r
                        .get("matches")
                        .and_then(Value::as_array)
                        .map(|marr| {
                            marr.iter()
                                .map(|m| {
                                    let path = m.get("path").map(|p| {
                                        let match_type = match p.get("type").and_then(Value::as_str)
                                        {
                                            Some("Exact") => PathMatchType::Exact,
                                            Some("RegularExpression") => {
                                                PathMatchType::RegularExpression
                                            }
                                            _ => PathMatchType::PathPrefix,
                                        };
                                        let value = p
                                            .get("value")
                                            .and_then(Value::as_str)
                                            .unwrap_or("/")
                                            .to_string();
                                        HttpPathMatch { match_type, value }
                                    });
                                    let headers = parse_header_matches(m);
                                    let query_params = m
                                        .get("queryParams")
                                        .and_then(Value::as_array)
                                        .map(|qarr| {
                                            qarr.iter()
                                                .filter_map(|q| {
                                                    Some(HttpQueryParamMatch {
                                                        match_type: parse_value_match_type(
                                                            q.get("type").and_then(Value::as_str),
                                                        ),
                                                        name: q.get("name")?.as_str()?.to_string(),
                                                        value: q
                                                            .get("value")?
                                                            .as_str()?
                                                            .to_string(),
                                                    })
                                                })
                                                .collect()
                                        })
                                        .unwrap_or_default();
                                    let method =
                                        m.get("method").and_then(Value::as_str).map(String::from);
                                    HttpRouteMatch {
                                        path,
                                        headers,
                                        query_params,
                                        method,
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default();

                    let timeouts = r.get("timeouts").map(|t| HttpRouteTimeouts {
                        request_ms: t
                            .get("request")
                            .and_then(Value::as_str)
                            .and_then(parse_k8s_duration_ms),
                        backend_request_ms: t
                            .get("backendRequest")
                            .and_then(Value::as_str)
                            .and_then(parse_k8s_duration_ms),
                    });

                    HttpRouteRule {
                        matches,
                        filters: parse_filters(r),
                        backend_refs: parse_backend_refs(r),
                        timeouts,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    Some(HttpRoute {
        name,
        namespace,
        parent_refs,
        hostnames,
        rules,
    })
}

fn parse_k8s_tls_route(v: &Value) -> Option<TlsRoute> {
    let name = v.pointer("/metadata/name")?.as_str()?.to_string();
    let namespace = v
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let spec = v.get("spec")?;
    let rules = spec
        .get("rules")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|r| TlsRouteRule {
                    backend_refs: parse_backend_refs(r),
                })
                .collect()
        })
        .unwrap_or_default();
    Some(TlsRoute {
        name,
        namespace,
        parent_refs: parse_parent_refs(spec),
        hostnames: parse_hostnames(spec),
        rules,
    })
}

fn parse_k8s_grpc_route(v: &Value) -> Option<GrpcRoute> {
    let name = v.pointer("/metadata/name")?.as_str()?.to_string();
    let namespace = v
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let spec = v.get("spec")?;
    let rules = spec
        .get("rules")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    let matches = r
                        .get("matches")
                        .and_then(Value::as_array)
                        .map(|marr| {
                            marr.iter()
                                .map(|m| GrpcRouteMatch {
                                    method: m.get("method").map(|mm| GrpcMethodMatch {
                                        match_type: parse_value_match_type(
                                            mm.get("type").and_then(Value::as_str),
                                        ),
                                        service: mm
                                            .get("service")
                                            .and_then(Value::as_str)
                                            .map(String::from),
                                        method: mm
                                            .get("method")
                                            .and_then(Value::as_str)
                                            .map(String::from),
                                    }),
                                    headers: parse_header_matches(m),
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    GrpcRouteRule {
                        matches,
                        filters: parse_filters(r),
                        backend_refs: parse_backend_refs(r),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    Some(GrpcRoute {
        name,
        namespace,
        parent_refs: parse_parent_refs(spec),
        hostnames: parse_hostnames(spec),
        rules,
    })
}

// ---------------------------------------------------------------------------
// Bounded ReDoS-safe pure-Rust Thompson NFA regular expression matcher
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum CharMatcher {
    Any,
    Literal(char),
    Digit,
    Word,
    Space,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl CharMatcher {
    fn matches(&self, c: char) -> bool {
        match self {
            CharMatcher::Any => c != '\n',
            CharMatcher::Literal(lit) => c == *lit,
            CharMatcher::Digit => c.is_ascii_digit(),
            CharMatcher::Word => c.is_ascii_alphanumeric() || c == '_',
            CharMatcher::Space => c.is_ascii_whitespace(),
            CharMatcher::Class { negated, ranges } => {
                let hit = ranges.iter().any(|(lo, hi)| c >= *lo && c <= *hi);
                if *negated { !hit } else { hit }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum NfaState {
    Char(CharMatcher, usize),
    Split(usize, usize),
    Jump(usize),
    Match,
}

struct NfaBuilder {
    states: Vec<NfaState>,
}

impl NfaBuilder {
    fn new() -> Self {
        Self { states: Vec::new() }
    }

    fn push(&mut self, state: NfaState) -> usize {
        let id = self.states.len();
        self.states.push(state);
        id
    }

    fn compile(pattern: &str) -> Option<(Vec<NfaState>, usize)> {
        let trimmed = pattern
            .strip_prefix('^')
            .unwrap_or(pattern)
            .strip_suffix('$')
            .unwrap_or_else(|| pattern.strip_prefix('^').unwrap_or(pattern));
        let chars: Vec<char> = trimmed.chars().collect();
        let mut builder = Self::new();
        let mut pos = 0usize;
        let (start, end) = builder.parse_alternation(&chars, &mut pos)?;
        if pos != chars.len() {
            return None;
        }
        let match_id = builder.push(NfaState::Match);
        builder.patch(end, match_id);
        Some((builder.states, start))
    }

    fn patch(&mut self, state_idx: usize, target: usize) {
        match &mut self.states[state_idx] {
            NfaState::Char(_, out) | NfaState::Jump(out) => *out = target,
            NfaState::Split(_, out2) => *out2 = target,
            NfaState::Match => {}
        }
    }

    fn parse_alternation(&mut self, chars: &[char], pos: &mut usize) -> Option<(usize, usize)> {
        let mut left = self.parse_concat(chars, pos)?;
        while *pos < chars.len() && chars[*pos] == '|' {
            *pos += 1;
            let right = self.parse_concat(chars, pos)?;
            let split = self.push(NfaState::Split(left.0, right.0));
            let join = self.push(NfaState::Jump(0));
            self.patch(left.1, join);
            self.patch(right.1, join);
            left = (split, join);
        }
        Some(left)
    }

    fn parse_concat(&mut self, chars: &[char], pos: &mut usize) -> Option<(usize, usize)> {
        let mut frag: Option<(usize, usize)> = None;
        while *pos < chars.len() && chars[*pos] != '|' && chars[*pos] != ')' {
            let atom = self.parse_quantified(chars, pos)?;
            frag = match frag {
                None => Some(atom),
                Some((s1, e1)) => {
                    self.patch(e1, atom.0);
                    Some((s1, atom.1))
                }
            };
        }
        match frag {
            Some(f) => Some(f),
            None => {
                let noop = self.push(NfaState::Jump(0));
                Some((noop, noop))
            }
        }
    }

    fn parse_quantified(&mut self, chars: &[char], pos: &mut usize) -> Option<(usize, usize)> {
        let (start, end) = self.parse_atom(chars, pos)?;
        if *pos < chars.len() {
            match chars[*pos] {
                '*' => {
                    *pos += 1;
                    let split = self.push(NfaState::Split(start, 0));
                    self.patch(end, split);
                    return Some((split, split));
                }
                '+' => {
                    *pos += 1;
                    let split = self.push(NfaState::Split(start, 0));
                    self.patch(end, split);
                    return Some((start, split));
                }
                '?' => {
                    *pos += 1;
                    let join = self.push(NfaState::Jump(0));
                    let split = self.push(NfaState::Split(start, join));
                    self.patch(end, join);
                    return Some((split, join));
                }
                _ => {}
            }
        }
        Some((start, end))
    }

    fn parse_atom(&mut self, chars: &[char], pos: &mut usize) -> Option<(usize, usize)> {
        if *pos >= chars.len() {
            return None;
        }
        let c = chars[*pos];
        match c {
            '(' => {
                *pos += 1;
                let inner = self.parse_alternation(chars, pos)?;
                if *pos >= chars.len() || chars[*pos] != ')' {
                    return None;
                }
                *pos += 1;
                Some(inner)
            }
            '[' => {
                *pos += 1;
                let negated = if *pos < chars.len() && chars[*pos] == '^' {
                    *pos += 1;
                    true
                } else {
                    false
                };
                let mut ranges = Vec::new();
                while *pos < chars.len() && chars[*pos] != ']' {
                    let ch = if chars[*pos] == '\\' && *pos + 1 < chars.len() {
                        *pos += 1;
                        chars[*pos]
                    } else {
                        chars[*pos]
                    };
                    *pos += 1;
                    if *pos + 1 < chars.len() && chars[*pos] == '-' && chars[*pos + 1] != ']' {
                        *pos += 1;
                        let hi = chars[*pos];
                        *pos += 1;
                        ranges.push((ch, hi));
                    } else {
                        ranges.push((ch, ch));
                    }
                }
                if *pos >= chars.len() || chars[*pos] != ']' {
                    return None;
                }
                *pos += 1;
                let s = self.push(NfaState::Char(CharMatcher::Class { negated, ranges }, 0));
                Some((s, s))
            }
            '.' => {
                *pos += 1;
                let s = self.push(NfaState::Char(CharMatcher::Any, 0));
                Some((s, s))
            }
            '\\' => {
                *pos += 1;
                if *pos >= chars.len() {
                    return None;
                }
                let esc = chars[*pos];
                *pos += 1;
                let matcher = match esc {
                    'd' => CharMatcher::Digit,
                    'w' => CharMatcher::Word,
                    's' => CharMatcher::Space,
                    other => CharMatcher::Literal(other),
                };
                let s = self.push(NfaState::Char(matcher, 0));
                Some((s, s))
            }
            '*' | '+' | '?' | ')' | '|' => None,
            lit => {
                *pos += 1;
                let s = self.push(NfaState::Char(CharMatcher::Literal(lit), 0));
                Some((s, s))
            }
        }
    }
}

/// Evaluates a bounded Thompson NFA full-string match (O(n * m) worst-case, immune to ReDoS).
pub fn regex_full_match(pattern: &str, input: &str) -> bool {
    if pattern.len() > 256 || input.len() > 4096 {
        return false;
    }
    let Some((states, start)) = NfaBuilder::compile(pattern) else {
        return false;
    };
    let n = states.len();
    let mut current = vec![false; n];
    let mut next = vec![false; n];
    add_epsilon(&states, start, &mut current);

    for ch in input.chars() {
        next.fill(false);
        for (idx, active) in current.iter().enumerate() {
            if !*active {
                continue;
            }
            if let NfaState::Char(ref matcher, out) = states[idx]
                && matcher.matches(ch)
            {
                add_epsilon(&states, out, &mut next);
            }
        }
        std::mem::swap(&mut current, &mut next);
    }

    current
        .iter()
        .enumerate()
        .any(|(idx, active)| *active && matches!(states[idx], NfaState::Match))
}

fn add_epsilon(states: &[NfaState], start: usize, visited: &mut [bool]) {
    let mut stack = vec![start];
    while let Some(id) = stack.pop() {
        if id >= states.len() || visited[id] {
            continue;
        }
        visited[id] = true;
        match states[id] {
            NfaState::Split(a, b) => {
                stack.push(a);
                stack.push(b);
            }
            NfaState::Jump(a) => stack.push(a),
            NfaState::Char(_, _) | NfaState::Match => {}
        }
    }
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
                tls: None,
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
                        ..Default::default()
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
                    ..Default::default()
                },
                HttpRouteRule {
                    matches: vec![HttpRouteMatch {
                        path: Some(HttpPathMatch {
                            match_type: PathMatchType::PathPrefix,
                            value: "/api/canary".to_string(),
                        }),
                        headers: vec![HttpHeaderMatch {
                            match_type: ValueMatchType::Exact,
                            name: "x-canary".to_string(),
                            value: "true".to_string(),
                        }],
                        query_params: vec![],
                        method: Some("GET".to_string()),
                    }],
                    backend_refs: vec![HttpBackendRef {
                        name: "canary-svc".to_string(),
                        namespace: None,
                        port: 9090,
                        weight: 1,
                    }],
                    ..Default::default()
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

    #[test]
    fn resolves_regex_path_query_params_redirect_tls_and_grpc_routes() {
        let mut router = GatewayRouter::new();
        router.upsert_route(HttpRoute {
            name: "regex-and-query".to_string(),
            namespace: "default".to_string(),
            parent_refs: vec![],
            hostnames: vec!["shop.example.com".to_string()],
            rules: vec![
                HttpRouteRule {
                    matches: vec![HttpRouteMatch {
                        path: Some(HttpPathMatch {
                            match_type: PathMatchType::RegularExpression,
                            value: "^/orders/[0-9]+/(items|summary)$".to_string(),
                        }),
                        query_params: vec![HttpQueryParamMatch {
                            match_type: ValueMatchType::Exact,
                            name: "v".to_string(),
                            value: "2".to_string(),
                        }],
                        ..Default::default()
                    }],
                    backend_refs: vec![HttpBackendRef {
                        name: "orders-v2".to_string(),
                        namespace: None,
                        port: 8080,
                        weight: 1,
                    }],
                    ..Default::default()
                },
                HttpRouteRule {
                    matches: vec![HttpRouteMatch {
                        path: Some(HttpPathMatch {
                            match_type: PathMatchType::PathPrefix,
                            value: "/legacy".to_string(),
                        }),
                        ..Default::default()
                    }],
                    filters: vec![HttpRouteFilter::RequestRedirect {
                        request_redirect: HttpRequestRedirectFilter {
                            scheme: Some("https".to_string()),
                            hostname: None,
                            path: None,
                            port: Some(443),
                            status_code: Some(301),
                        },
                    }],
                    backend_refs: vec![],
                    timeouts: None,
                },
            ],
        });

        router.upsert_tls_route(TlsRoute {
            name: "passthrough".to_string(),
            namespace: "default".to_string(),
            parent_refs: vec![],
            hostnames: vec!["db.example.com".to_string()],
            rules: vec![TlsRouteRule {
                backend_refs: vec![HttpBackendRef {
                    name: "pg-tls".to_string(),
                    namespace: None,
                    port: 5432,
                    weight: 1,
                }],
            }],
        });

        router.upsert_grpc_route(GrpcRoute {
            name: "payments-grpc".to_string(),
            namespace: "default".to_string(),
            parent_refs: vec![],
            hostnames: vec!["grpc.example.com".to_string()],
            rules: vec![GrpcRouteRule {
                matches: vec![GrpcRouteMatch {
                    method: Some(GrpcMethodMatch {
                        match_type: ValueMatchType::Exact,
                        service: Some("payments.v1.Ledger".to_string()),
                        method: Some("Charge".to_string()),
                    }),
                    headers: vec![],
                }],
                filters: vec![],
                backend_refs: vec![HttpBackendRef {
                    name: "ledger-svc".to_string(),
                    namespace: None,
                    port: 50051,
                    weight: 1,
                }],
            }],
        });

        let empty = BTreeMap::new();
        let matched = router
            .resolve(&RouteRequest {
                host: "shop.example.com",
                path: "/orders/4291/items?v=2",
                method: "GET",
                headers: &empty,
            })
            .unwrap();
        assert_eq!(matched.service_name, "orders-v2");

        // Missing query parameter does not match
        assert!(
            router
                .resolve(&RouteRequest {
                    host: "shop.example.com",
                    path: "/orders/4291/items?v=1",
                    method: "GET",
                    headers: &empty,
                })
                .is_none()
        );

        // Redirect filter resolves as RouteAction::Redirect
        let redir = router
            .resolve_action(&RouteRequest {
                host: "shop.example.com",
                path: "/legacy/home",
                method: "GET",
                headers: &empty,
            })
            .unwrap();
        assert!(matches!(
            redir,
            RouteAction::Redirect {
                redirect: HttpRequestRedirectFilter {
                    status_code: Some(301),
                    ..
                },
                ..
            }
        ));

        // TLSRoute resolution
        let tls = router.resolve_tls("db.example.com").unwrap();
        assert_eq!(tls.service_name, "pg-tls");
        assert_eq!(tls.port, 5432);

        // GRPCRoute resolution
        let grpc = router
            .resolve_grpc("grpc.example.com", "/payments.v1.Ledger/Charge", &empty)
            .unwrap();
        assert_eq!(grpc.service_name, "ledger-svc");
        assert_eq!(grpc.port, 50051);
    }

    #[test]
    fn loads_k8s_gateway_resources_from_store_and_reconciles_status() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        store
            .put(
                b"k8s/gateway.networking.k8s.io/v1/gatewayclasses/tachyk".to_vec(),
                br#"{"metadata":{"name":"tachyk"},"spec":{"controllerName":"tachyk.dev/gateway-controller"}}"#
                    .to_vec(),
            )
            .unwrap();
        store
            .put(
                b"k8s/gateway.networking.k8s.io/v1/gateways/default/edge".to_vec(),
                br#"{"metadata":{"name":"edge","namespace":"default"},"spec":{"gatewayClassName":"tachyk","listeners":[{"name":"https","hostname":"app.example.com","port":443,"protocol":"HTTPS"}]}}"#
                    .to_vec(),
            )
            .unwrap();
        store
            .put(
                b"k8s/gateway.networking.k8s.io/v1/httproutes/default/app".to_vec(),
                br#"{"metadata":{"name":"app","namespace":"default"},"spec":{"parentRefs":[{"name":"edge"}],"hostnames":["app.example.com"],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/v1"}}],"backendRefs":[{"name":"app-svc","port":8080,"weight":1}]}]}}"#
                    .to_vec(),
            )
            .unwrap();

        let mut router = GatewayRouter::new();
        router.load_from_store(&store);
        assert_eq!(router.classes().len(), 1);
        assert_eq!(router.gateways().len(), 1);
        assert_eq!(router.routes().len(), 1);
        assert_eq!(
            router.https_hostnames(),
            vec!["app.example.com".to_string()]
        );

        let updated = reconcile_gateway_status(&store, Some("127.0.0.1"));
        // GatewayClass, Gateway, and HTTPRoute each receive reconciled status.
        assert_eq!(updated, 3);
        let class_json: Value = serde_json::from_slice(
            &store
                .get(b"k8s/gateway.networking.k8s.io/v1/gatewayclasses/tachyk")
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(
            class_json
                .pointer("/status/conditions/0/type")
                .and_then(Value::as_str),
            Some("Accepted")
        );
        assert_eq!(
            class_json
                .pointer("/status/conditions/0/status")
                .and_then(Value::as_str),
            Some("True")
        );
        assert_eq!(reconcile_gateway_status(&store, Some("127.0.0.1")), 0);
        let gw_json: Value = serde_json::from_slice(
            &store
                .get(b"k8s/gateway.networking.k8s.io/v1/gateways/default/edge")
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(
            gw_json
                .pointer("/status/conditions/1/type")
                .and_then(Value::as_str),
            Some("Programmed")
        );
    }
}

#[cfg(test)]
mod reference_grant_security_tests {
    use super::*;

    #[test]
    fn cross_namespace_backend_requires_reference_grant() {
        let mut router = GatewayRouter::new();
        router.upsert_route(HttpRoute {
            namespace: "tenant-a".to_string(),
            name: "leak-route".to_string(),
            parent_refs: vec![],
            hostnames: vec!["app.example.com".to_string()],
            rules: vec![HttpRouteRule {
                matches: vec![],
                filters: vec![],
                backend_refs: vec![HttpBackendRef {
                    name: "internal-admin".to_string(),
                    namespace: Some("kube-system".to_string()),
                    port: 8080,
                    weight: 1,
                }],
                timeouts: None,
            }],
        });

        let headers = BTreeMap::new();
        let req = RouteRequest {
            host: "app.example.com",
            method: "GET",
            path: "/",
            headers: &headers,
        };

        // Denied by default without ReferenceGrant
        assert!(router.resolve(&req).is_none());

        // Allowed once target namespace grants explicit ReferenceGrant
        router.upsert_reference_grant(ReferenceGrant {
            namespace: "kube-system".to_string(),
            name: "allow-tenant-a".to_string(),
            from: vec![ReferenceGrantFrom {
                group: "gateway.networking.k8s.io".to_string(),
                kind: "HTTPRoute".to_string(),
                namespace: "tenant-a".to_string(),
            }],
            to: vec![ReferenceGrantTo {
                group: String::new(),
                kind: "Service".to_string(),
                name: Some("internal-admin".to_string()),
            }],
        });

        let resolved = router.resolve(&req);
        assert!(matches!(
            resolved,
            Some(b) if b.service_namespace == "kube-system" && b.service_name == "internal-admin"
        ));
    }
}

/// Parses a Gateway API `ReferenceGrant` (`gateway.networking.k8s.io/v1` or `v1beta1`).
/// Entries missing the required `group`, `kind`, or `namespace` fields are skipped.
fn parse_k8s_reference_grant(v: &Value) -> Option<ReferenceGrant> {
    let name = v.pointer("/metadata/name")?.as_str()?.to_string();
    let namespace = v
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let spec = v.get("spec")?;
    let from = spec
        .get("from")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| {
                    Some(ReferenceGrantFrom {
                        group: f.get("group")?.as_str()?.to_string(),
                        kind: f.get("kind")?.as_str()?.to_string(),
                        namespace: f.get("namespace")?.as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let to = spec
        .get("to")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| {
                    Some(ReferenceGrantTo {
                        group: t.get("group")?.as_str()?.to_string(),
                        kind: t.get("kind")?.as_str()?.to_string(),
                        name: match t.get("name") {
                            None => None,
                            Some(Value::String(name)) => Some(name.clone()),
                            Some(_) => return None,
                        },
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(ReferenceGrant {
        namespace,
        name,
        from,
        to,
    })
}

#[cfg(test)]
mod reference_grant_store_sync_tests {
    use super::*;
    use serde_json::json;

    fn put_json(store: &Store, key: &str, v: Value) {
        store
            .put(key.as_bytes().to_vec(), serde_json::to_vec(&v).unwrap())
            .unwrap();
    }

    fn cross_ns_route() -> HttpRoute {
        HttpRoute {
            namespace: "tenant-a".to_string(),
            name: "route-a".to_string(),
            parent_refs: vec![],
            hostnames: vec!["app.example.com".to_string()],
            rules: vec![HttpRouteRule {
                matches: vec![],
                filters: vec![],
                backend_refs: vec![HttpBackendRef {
                    name: "svc-b".to_string(),
                    namespace: Some("tenant-b".to_string()),
                    port: 8080,
                    weight: 1,
                }],
                timeouts: None,
            }],
        }
    }

    fn grant(api_version: &str, from_ns: &str) -> Value {
        json!({
            "apiVersion": api_version,
            "kind": "ReferenceGrant",
            "metadata": { "name": "allow-a", "namespace": "tenant-b" },
            "spec": {
                "from": [{ "group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": from_ns }],
                "to": [{ "group": "", "kind": "Service", "name": "svc-b" }]
            }
        })
    }

    fn resolved(router: &GatewayRouter) -> bool {
        let headers = BTreeMap::new();
        let req = RouteRequest {
            host: "app.example.com",
            method: "GET",
            path: "/",
            headers: &headers,
        };
        matches!(router.resolve(&req), Some(b) if b.service_namespace == "tenant-b")
    }

    #[test]
    fn reference_grants_sync_from_store_for_v1_and_v1beta1() {
        for (prefix, api_version) in [
            (
                "k8s/gateway.networking.k8s.io/v1/referencegrants/",
                "gateway.networking.k8s.io/v1",
            ),
            (
                "k8s/gateway.networking.k8s.io/v1beta1/referencegrants/",
                "gateway.networking.k8s.io/v1beta1",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
            put_json(
                &store,
                "k8s/gateway.networking.k8s.io/v1/httproutes/tenant-a/route-a",
                serde_json::to_value(cross_ns_route()).unwrap_or(Value::Null),
            );
            // Store the route in Kubernetes JSON form.
            put_json(
                &store,
                "k8s/gateway.networking.k8s.io/v1/httproutes/tenant-a/route-a",
                json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": { "name": "route-a", "namespace": "tenant-a" },
                    "spec": {
                        "hostnames": ["app.example.com"],
                        "rules": [{ "backendRefs": [{ "name": "svc-b", "namespace": "tenant-b", "port": 8080 }] }]
                    }
                }),
            );
            let mut router = GatewayRouter::new();
            router.load_from_store(&store);
            assert!(
                !resolved(&router),
                "cross-namespace backend must be denied without a grant ({api_version})"
            );

            // A grant from an unrelated namespace must not authorize tenant-a.
            put_json(
                &store,
                &format!("{prefix}tenant-b/allow-a"),
                grant(api_version, "tenant-c"),
            );
            router.load_from_store(&store);
            assert!(
                !resolved(&router),
                "grant for another namespace must not authorize tenant-a"
            );

            put_json(
                &store,
                &format!("{prefix}tenant-b/allow-a"),
                grant(api_version, "tenant-a"),
            );
            router.load_from_store(&store);
            assert_eq!(router.reference_grants().len(), 1);
            assert!(
                resolved(&router),
                "YAML-applied {api_version} ReferenceGrant must authorize the route"
            );
        }
    }
}
