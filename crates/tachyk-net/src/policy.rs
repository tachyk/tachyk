//! Kubernetes `NetworkPolicy` (`networking.k8s.io/v1`) evaluation engine.
//!
//! Evaluates ingress and egress rules with full Kubernetes semantics:
//! - `podSelector` and `namespaceSelector` (including `matchLabels` and `matchExpressions`)
//! - `ipBlock` CIDR matching with `except` exclusions (IPv4 and IPv6)
//! - `ports` matching with port ranges (`endPort`) and protocols (`TCP`, `UDP`, `SCTP`)
//! - Default-deny semantics whenever at least one policy selects a pod for a direction
//! - Integration helper producing `SockPolicy` verdicts for `SockmapDataplane`

use crate::sockmap::{SockKey, SockPolicy};

/// Namespace label or annotation key enabling strict multi-tenancy isolation.
pub const TENANT_ISOLATION_KEY: &str = "tachyk.dev/tenant-isolation";

/// Value of `TENANT_ISOLATION_KEY` that activates strict cross-namespace isolation.
pub const TENANT_ISOLATION_STRICT: &str = "strict";
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Traffic direction evaluated by a `NetworkPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyDirection {
    Ingress,
    Egress,
}

/// Transport protocol for a `NetworkPolicyPort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PolicyProtocol {
    #[default]
    Tcp,
    Udp,
    Sctp,
}

/// Label selector supporting both `matchLabels` and `matchExpressions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelSelector {
    #[serde(default)]
    pub match_labels: BTreeMap<String, String>,
    #[serde(default)]
    pub match_expressions: Vec<LabelSelectorRequirement>,
}

impl LabelSelector {
    /// Returns true if `labels` satisfy every `matchLabels` and `matchExpressions` constraint.
    /// An empty selector matches all objects.
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        for (k, v) in &self.match_labels {
            if labels.get(k) != Some(v) {
                return false;
            }
        }
        for expr in &self.match_expressions {
            if !expr.matches(labels) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelSelectorRequirement {
    pub key: String,
    pub operator: String,
    #[serde(default)]
    pub values: Vec<String>,
}

impl LabelSelectorRequirement {
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        let val = labels.get(&self.key);
        match self.operator.as_str() {
            "In" => val.is_some_and(|v| self.values.iter().any(|x| x == v)),
            "NotIn" => val.is_none_or(|v| !self.values.iter().any(|x| x == v)),
            "Exists" => val.is_some(),
            "DoesNotExist" => val.is_none(),
            _ => false,
        }
    }
}

/// CIDR block with optional excluded sub-CIDRs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpBlock {
    pub cidr: String,
    #[serde(default)]
    pub except: Vec<String>,
}

impl IpBlock {
    pub fn matches(&self, ip: IpAddr) -> bool {
        if !cidr_contains(&self.cidr, ip) {
            return false;
        }
        !self.except.iter().any(|ex| cidr_contains(ex, ip))
    }
}

/// Peer selector inside an ingress `from` or egress `to` rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPolicyPeer {
    pub pod_selector: Option<LabelSelector>,
    pub namespace_selector: Option<LabelSelector>,
    pub ip_block: Option<IpBlock>,
}

/// Port and protocol specification inside a `NetworkPolicy` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPolicyPort {
    #[serde(default)]
    pub protocol: PolicyProtocol,
    pub port: Option<u16>,
    pub end_port: Option<u16>,
}

impl NetworkPolicyPort {
    pub fn matches(&self, protocol: PolicyProtocol, port: u16) -> bool {
        if self.protocol != protocol {
            return false;
        }
        match (self.port, self.end_port) {
            (None, _) => true,
            (Some(start), None) => port == start,
            (Some(start), Some(end)) => port >= start && port <= end,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicyIngressRule {
    #[serde(default)]
    pub from: Vec<NetworkPolicyPeer>,
    #[serde(default)]
    pub ports: Vec<NetworkPolicyPort>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicyEgressRule {
    #[serde(default)]
    pub to: Vec<NetworkPolicyPeer>,
    #[serde(default)]
    pub ports: Vec<NetworkPolicyPort>,
}

/// Kubernetes `networking.k8s.io/v1` `NetworkPolicy`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPolicy {
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub pod_selector: LabelSelector,
    #[serde(default)]
    pub policy_types: Vec<PolicyDirection>,
    #[serde(default)]
    pub ingress: Vec<NetworkPolicyIngressRule>,
    #[serde(default)]
    pub egress: Vec<NetworkPolicyEgressRule>,
}

impl NetworkPolicy {
    /// Effective policy types following Kubernetes defaults:
    /// - If `policy_types` is explicitly specified, use it.
    /// - Otherwise, Ingress is always implied, and Egress is implied when `egress` is non-empty.
    pub fn effective_policy_types(&self) -> (bool, bool) {
        if !self.policy_types.is_empty() {
            let ing = self.policy_types.contains(&PolicyDirection::Ingress);
            let egr = self.policy_types.contains(&PolicyDirection::Egress);
            return (ing, egr);
        }
        (true, !self.egress.is_empty())
    }
}

/// Identity of a pod or external endpoint used during policy evaluation.
#[derive(Debug, Clone)]
pub struct EndpointIdentity {
    pub ip: IpAddr,
    pub namespace: Option<String>,
    pub namespace_labels: BTreeMap<String, String>,
    pub pod_labels: BTreeMap<String, String>,
}

/// Evaluation verdict for a connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allow,
    Deny,
}

/// Evaluates Kubernetes `NetworkPolicy` rules across a set of policies, with optional
/// cluster-wide or per-namespace strict multi-tenancy cross-namespace isolation.
#[derive(Debug, Clone, Default)]
pub struct NetworkPolicyEngine {
    policies: Vec<NetworkPolicy>,
    default_deny_cross_namespace: bool,
    strict_namespaces: BTreeSet<String>,
}

impl NetworkPolicyEngine {
    pub fn new(policies: Vec<NetworkPolicy>) -> Self {
        Self {
            policies,
            default_deny_cross_namespace: false,
            strict_namespaces: BTreeSet::new(),
        }
    }

    pub fn with_multi_tenancy_isolation(mut self, enabled: bool) -> Self {
        self.default_deny_cross_namespace = enabled;
        self
    }

    pub fn set_multi_tenancy_isolation(&mut self, enabled: bool) {
        self.default_deny_cross_namespace = enabled;
    }

    pub fn multi_tenancy_isolation(&self) -> bool {
        self.default_deny_cross_namespace
    }

    pub fn set_strict_namespace(&mut self, namespace: impl Into<String>, strict: bool) {
        let ns = namespace.into();
        if strict {
            self.strict_namespaces.insert(ns);
        } else {
            self.strict_namespaces.remove(&ns);
        }
    }

    pub fn is_namespace_isolated(&self, namespace: &str) -> bool {
        self.default_deny_cross_namespace || self.strict_namespaces.contains(namespace)
    }

    pub fn upsert(&mut self, policy: NetworkPolicy) {
        if let Some(slot) = self
            .policies
            .iter_mut()
            .find(|p| p.namespace == policy.namespace && p.name == policy.name)
        {
            *slot = policy;
        } else {
            self.policies.push(policy);
        }
    }

    pub fn remove(&mut self, namespace: &str, name: &str) {
        self.policies
            .retain(|p| !(p.namespace == namespace && p.name == name));
    }

    pub fn policies(&self) -> &[NetworkPolicy] {
        &self.policies
    }

    fn is_cross_namespace_isolated(&self, ns_a: &str, ns_b: &str) -> bool {
        if ns_a == ns_b {
            return false;
        }
        self.default_deny_cross_namespace
            || self.strict_namespaces.contains(ns_a)
            || self.strict_namespaces.contains(ns_b)
    }

    /// Evaluates whether cross-namespace Service/DNS discovery from a pod in `src_ns`
    /// to a target in `dst_ns` is permitted under multi-tenancy isolation.
    pub fn allows_cross_namespace_discovery(
        &self,
        src_ns: &str,
        src_pod_labels: &BTreeMap<String, String>,
        src_ns_labels: &BTreeMap<String, String>,
        dst_ns: &str,
        dst_ns_labels: &BTreeMap<String, String>,
    ) -> bool {
        if src_ns == dst_ns || dst_ns == "kube-system" {
            return true;
        }
        if !self.is_cross_namespace_isolated(src_ns, dst_ns) {
            return true;
        }
        let dummy_src = EndpointIdentity {
            ip: IpAddr::V4(std::net::Ipv4Addr::new(10, 244, 0, 1)),
            namespace: Some(src_ns.to_string()),
            pod_labels: src_pod_labels.clone(),
            namespace_labels: src_ns_labels.clone(),
        };
        let dummy_dst = EndpointIdentity {
            ip: IpAddr::V4(std::net::Ipv4Addr::new(10, 244, 0, 2)),
            namespace: Some(dst_ns.to_string()),
            pod_labels: BTreeMap::new(),
            namespace_labels: dst_ns_labels.clone(),
        };
        // Explicit NetworkPolicy egress from src_ns to dst_ns OR ingress in dst_ns from src_ns
        // must permit cross-namespace communication.
        let egress_allowed = self.policies.iter().any(|p| {
            let (_, has_egr) = p.effective_policy_types();
            p.namespace == src_ns
                && has_egr
                && p.pod_selector.matches(src_pod_labels)
                && p.egress
                    .iter()
                    .any(|rule| peers_match(&rule.to, src_ns, &dummy_dst))
        });
        let ingress_allowed = self.policies.iter().any(|p| {
            let (has_ing, _) = p.effective_policy_types();
            p.namespace == dst_ns
                && has_ing
                && p.ingress
                    .iter()
                    .any(|rule| peers_match(&rule.from, dst_ns, &dummy_src))
        });
        egress_allowed || ingress_allowed
    }

    /// Evaluates whether traffic from `src` to `dst` on `(protocol, dst_port)` is allowed
    /// in the given `direction` (where `subject` is `dst` for Ingress and `src` for Egress).
    pub fn evaluate(
        &self,
        direction: PolicyDirection,
        src: &EndpointIdentity,
        dst: &EndpointIdentity,
        protocol: PolicyProtocol,
        dst_port: u16,
    ) -> PolicyVerdict {
        let (subject, peer) = match direction {
            PolicyDirection::Ingress => (dst, src),
            PolicyDirection::Egress => (src, dst),
        };
        let Some(subject_ns) = subject.namespace.as_deref() else {
            return PolicyVerdict::Allow;
        };

        let mut selected = false;
        for policy in &self.policies {
            if policy.namespace != subject_ns {
                continue;
            }
            let (has_ing, has_egr) = policy.effective_policy_types();
            let applies_dir = match direction {
                PolicyDirection::Ingress => has_ing,
                PolicyDirection::Egress => has_egr,
            };
            if !applies_dir || !policy.pod_selector.matches(&subject.pod_labels) {
                continue;
            }
            selected = true;
            match direction {
                PolicyDirection::Ingress => {
                    if policy.ingress.iter().any(|rule| {
                        ports_match(&rule.ports, protocol, dst_port)
                            && peers_match(&rule.from, subject_ns, peer)
                    }) {
                        return PolicyVerdict::Allow;
                    }
                }
                PolicyDirection::Egress => {
                    if policy.egress.iter().any(|rule| {
                        ports_match(&rule.ports, protocol, dst_port)
                            && peers_match(&rule.to, subject_ns, peer)
                    }) {
                        return PolicyVerdict::Allow;
                    }
                }
            }
        }

        if selected {
            return PolicyVerdict::Deny;
        }

        // Strict multi-tenancy isolation: deny cross-namespace traffic by default unless
        // an explicit NetworkPolicy permitted it above.
        if let Some(peer_ns) = peer.namespace.as_deref()
            && self.is_cross_namespace_isolated(subject_ns, peer_ns)
        {
            return PolicyVerdict::Deny;
        }

        PolicyVerdict::Allow
    }

    /// Evaluates both Egress (on `src`) and Ingress (on `dst`) and maps the combined verdict
    /// directly into a `SockPolicy` for `SockmapDataplane`.
    pub fn sock_policy_for_flow(
        &self,
        src: &EndpointIdentity,
        dst: &EndpointIdentity,
        protocol: PolicyProtocol,
        dst_port: u16,
        peer_key: SockKey,
    ) -> SockPolicy {
        let egress = self.evaluate(PolicyDirection::Egress, src, dst, protocol, dst_port);
        let ingress = self.evaluate(PolicyDirection::Ingress, src, dst, protocol, dst_port);
        if egress == PolicyVerdict::Allow && ingress == PolicyVerdict::Allow {
            SockPolicy::Redirect { peer: peer_key }
        } else {
            SockPolicy::Drop
        }
    }
}

fn ports_match(ports: &[NetworkPolicyPort], protocol: PolicyProtocol, dst_port: u16) -> bool {
    if ports.is_empty() {
        return true;
    }
    ports.iter().any(|p| p.matches(protocol, dst_port))
}

fn peers_match(peers: &[NetworkPolicyPeer], policy_ns: &str, peer: &EndpointIdentity) -> bool {
    if peers.is_empty() {
        return true;
    }
    peers.iter().any(|p| peer_matches(p, policy_ns, peer))
}

fn peer_matches(rule: &NetworkPolicyPeer, policy_ns: &str, peer: &EndpointIdentity) -> bool {
    if let Some(ref ip_block) = rule.ip_block {
        return ip_block.matches(peer.ip);
    }
    match (&rule.namespace_selector, &rule.pod_selector) {
        (None, None) => true,
        (Some(ns_sel), None) => peer.namespace.is_some() && ns_sel.matches(&peer.namespace_labels),
        (None, Some(pod_sel)) => {
            peer.namespace.as_deref() == Some(policy_ns) && pod_sel.matches(&peer.pod_labels)
        }
        (Some(ns_sel), Some(pod_sel)) => {
            peer.namespace.is_some()
                && ns_sel.matches(&peer.namespace_labels)
                && pod_sel.matches(&peer.pod_labels)
        }
    }
}

/// Returns true if `ip` is contained within `cidr` (e.g. `10.244.0.0/16` or `fd00::/48`).
pub fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    match (net_ip, ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (ipv4_to_u32(net) & mask) == (ipv4_to_u32(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (ipv6_to_u128(net) & mask) == (ipv6_to_u128(addr) & mask)
        }
        _ => false,
    }
}

fn ipv4_to_u32(ip: Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets())
}

fn ipv6_to_u128(ip: Ipv6Addr) -> u128 {
    u128::from_be_bytes(ip.octets())
}

/// Parses a Kubernetes `networking.k8s.io/v1` `NetworkPolicy` JSON object into a `NetworkPolicy`.
pub fn parse_k8s_network_policy(val: &serde_json::Value) -> Option<NetworkPolicy> {
    let md = val.get("metadata")?;
    let name = md.get("name")?.as_str()?.to_string();
    let namespace = md
        .get("namespace")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("default")
        .to_string();
    let spec = val.get("spec")?;

    let parse_selector = |v: &serde_json::Value| -> LabelSelector {
        let mut match_labels = BTreeMap::new();
        if let Some(ml) = v.get("matchLabels").and_then(serde_json::Value::as_object) {
            for (k, mv) in ml {
                if let Some(s) = mv.as_str() {
                    match_labels.insert(k.clone(), s.to_string());
                }
            }
        }
        let mut match_expressions = Vec::new();
        if let Some(exprs) = v
            .get("matchExpressions")
            .and_then(serde_json::Value::as_array)
        {
            for e in exprs {
                let key = e
                    .get("key")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let operator = e
                    .get("operator")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let values = e
                    .get("values")
                    .and_then(serde_json::Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                if !key.is_empty() && !operator.is_empty() {
                    match_expressions.push(LabelSelectorRequirement {
                        key,
                        operator,
                        values,
                    });
                }
            }
        }
        LabelSelector {
            match_labels,
            match_expressions,
        }
    };

    let parse_peers = |arr: Option<&Vec<serde_json::Value>>| -> Vec<NetworkPolicyPeer> {
        let Some(items) = arr else {
            return Vec::new();
        };
        items
            .iter()
            .map(|p| {
                let pod_selector = p.get("podSelector").map(&parse_selector);
                let namespace_selector = p.get("namespaceSelector").map(&parse_selector);
                let ip_block = p.get("ipBlock").and_then(|ib| {
                    let cidr = ib.get("cidr")?.as_str()?.to_string();
                    let except = ib
                        .get("except")
                        .and_then(serde_json::Value::as_array)
                        .map(|ex| {
                            ex.iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(IpBlock { cidr, except })
                });
                NetworkPolicyPeer {
                    pod_selector,
                    namespace_selector,
                    ip_block,
                }
            })
            .collect()
    };

    let parse_ports = |arr: Option<&Vec<serde_json::Value>>| -> Vec<NetworkPolicyPort> {
        let Some(items) = arr else {
            return Vec::new();
        };
        items
            .iter()
            .map(|p| {
                let protocol = p
                    .get("protocol")
                    .and_then(serde_json::Value::as_str)
                    .map_or(PolicyProtocol::Tcp, |s| {
                        match s.to_ascii_uppercase().as_str() {
                            "UDP" => PolicyProtocol::Udp,
                            "SCTP" => PolicyProtocol::Sctp,
                            _ => PolicyProtocol::Tcp,
                        }
                    });
                let port = p
                    .get("port")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok());
                let end_port = p
                    .get("endPort")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok());
                NetworkPolicyPort {
                    protocol,
                    port,
                    end_port,
                }
            })
            .collect()
    };

    let pod_selector = spec
        .get("podSelector")
        .map(&parse_selector)
        .unwrap_or_default();
    let policy_types = spec
        .get("policyTypes")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .filter_map(|s| match s {
                    "Ingress" => Some(PolicyDirection::Ingress),
                    "Egress" => Some(PolicyDirection::Egress),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let ingress = spec
        .get("ingress")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|r| NetworkPolicyIngressRule {
                    from: parse_peers(r.get("from").and_then(serde_json::Value::as_array)),
                    ports: parse_ports(r.get("ports").and_then(serde_json::Value::as_array)),
                })
                .collect()
        })
        .unwrap_or_default();
    let egress = spec
        .get("egress")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|r| NetworkPolicyEgressRule {
                    to: parse_peers(r.get("to").and_then(serde_json::Value::as_array)),
                    ports: parse_ports(r.get("ports").and_then(serde_json::Value::as_array)),
                })
                .collect()
        })
        .unwrap_or_default();

    Some(NetworkPolicy {
        namespace,
        name,
        pod_selector,
        policy_types,
        ingress,
        egress,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV4;

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn default_deny_and_selective_ingress_allow() {
        let deny_all = NetworkPolicy {
            name: "default-deny-ingress".to_string(),
            namespace: "prod".to_string(),
            pod_selector: LabelSelector::default(),
            policy_types: vec![PolicyDirection::Ingress],
            ingress: vec![],
            egress: vec![],
        };
        let allow_web_to_db = NetworkPolicy {
            name: "allow-web-to-db".to_string(),
            namespace: "prod".to_string(),
            pod_selector: LabelSelector {
                match_labels: labels(&[("app", "db")]),
                match_expressions: vec![],
            },
            policy_types: vec![PolicyDirection::Ingress],
            ingress: vec![NetworkPolicyIngressRule {
                from: vec![NetworkPolicyPeer {
                    pod_selector: Some(LabelSelector {
                        match_labels: labels(&[("app", "web")]),
                        match_expressions: vec![],
                    }),
                    namespace_selector: None,
                    ip_block: None,
                }],
                ports: vec![NetworkPolicyPort {
                    protocol: PolicyProtocol::Tcp,
                    port: Some(5432),
                    end_port: None,
                }],
            }],
            egress: vec![],
        };

        let engine = NetworkPolicyEngine::new(vec![deny_all, allow_web_to_db]);

        let web = EndpointIdentity {
            ip: IpAddr::V4(Ipv4Addr::new(10, 244, 0, 10)),
            namespace: Some("prod".to_string()),
            namespace_labels: labels(&[("env", "prod")]),
            pod_labels: labels(&[("app", "web")]),
        };
        let rogue = EndpointIdentity {
            ip: IpAddr::V4(Ipv4Addr::new(10, 244, 0, 99)),
            namespace: Some("prod".to_string()),
            namespace_labels: labels(&[("env", "prod")]),
            pod_labels: labels(&[("app", "rogue")]),
        };
        let db = EndpointIdentity {
            ip: IpAddr::V4(Ipv4Addr::new(10, 244, 0, 20)),
            namespace: Some("prod".to_string()),
            namespace_labels: labels(&[("env", "prod")]),
            pod_labels: labels(&[("app", "db")]),
        };

        assert_eq!(
            engine.evaluate(
                PolicyDirection::Ingress,
                &web,
                &db,
                PolicyProtocol::Tcp,
                5432
            ),
            PolicyVerdict::Allow
        );
        assert_eq!(
            engine.evaluate(
                PolicyDirection::Ingress,
                &web,
                &db,
                PolicyProtocol::Tcp,
                6379
            ),
            PolicyVerdict::Deny
        );
        assert_eq!(
            engine.evaluate(
                PolicyDirection::Ingress,
                &rogue,
                &db,
                PolicyProtocol::Tcp,
                5432
            ),
            PolicyVerdict::Deny
        );

        let peer_key = SockKey::from_addrs(
            SocketAddrV4::new(Ipv4Addr::new(10, 244, 0, 10), 40000),
            SocketAddrV4::new(Ipv4Addr::new(10, 244, 0, 20), 5432),
        );
        assert_eq!(
            engine.sock_policy_for_flow(&web, &db, PolicyProtocol::Tcp, 5432, peer_key),
            SockPolicy::Redirect { peer: peer_key }
        );
        assert_eq!(
            engine.sock_policy_for_flow(&rogue, &db, PolicyProtocol::Tcp, 5432, peer_key),
            SockPolicy::Drop
        );
    }

    #[test]
    fn egress_ipblock_with_except_and_port_range() {
        let pol = NetworkPolicy {
            name: "egress-cidr".to_string(),
            namespace: "prod".to_string(),
            pod_selector: LabelSelector {
                match_labels: labels(&[("app", "worker")]),
                match_expressions: vec![],
            },
            policy_types: vec![PolicyDirection::Egress],
            ingress: vec![],
            egress: vec![NetworkPolicyEgressRule {
                to: vec![NetworkPolicyPeer {
                    pod_selector: None,
                    namespace_selector: None,
                    ip_block: Some(IpBlock {
                        cidr: "10.0.0.0/8".to_string(),
                        except: vec!["10.96.0.0/12".to_string()],
                    }),
                }],
                ports: vec![NetworkPolicyPort {
                    protocol: PolicyProtocol::Tcp,
                    port: Some(8000),
                    end_port: Some(8080),
                }],
            }],
        };
        let engine = NetworkPolicyEngine::new(vec![pol]);
        let worker = EndpointIdentity {
            ip: IpAddr::V4(Ipv4Addr::new(10, 244, 1, 5)),
            namespace: Some("prod".to_string()),
            namespace_labels: BTreeMap::new(),
            pod_labels: labels(&[("app", "worker")]),
        };
        let allowed_ext = EndpointIdentity {
            ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            namespace: None,
            namespace_labels: BTreeMap::new(),
            pod_labels: BTreeMap::new(),
        };
        let excluded_ext = EndpointIdentity {
            ip: IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
            namespace: None,
            namespace_labels: BTreeMap::new(),
            pod_labels: BTreeMap::new(),
        };

        assert_eq!(
            engine.evaluate(
                PolicyDirection::Egress,
                &worker,
                &allowed_ext,
                PolicyProtocol::Tcp,
                8042
            ),
            PolicyVerdict::Allow
        );
        assert_eq!(
            engine.evaluate(
                PolicyDirection::Egress,
                &worker,
                &excluded_ext,
                PolicyProtocol::Tcp,
                8042
            ),
            PolicyVerdict::Deny
        );
        assert_eq!(
            engine.evaluate(
                PolicyDirection::Egress,
                &worker,
                &allowed_ext,
                PolicyProtocol::Tcp,
                9000
            ),
            PolicyVerdict::Deny
        );
    }
}
