//! Kubernetes NetworkPolicy conformance suite for `EbpfNetworkPolicyEnforcer`
//! driven by `NetworkPolicyEngine`, covering default-allow, default-deny,
//! podSelector, namespaceSelector, port/protocol ranges, ipBlock + except,
//! additive union semantics, dynamic updates, and Prometheus metrics.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use tachyk_net::{
    EbpfNetworkPolicyEnforcer, EndpointIdentity, IpBlock, LabelSelector, LabelSelectorRequirement,
    NetlinkExecutor, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyEngine,
    NetworkPolicyIngressRule, NetworkPolicyPeer, NetworkPolicyPort, PolicyDirection,
    PolicyProtocol, PolicyVerdict, build_cgroup_skb_policy_program, build_tc_policy_program,
    ebpf_policy_global_metrics,
};

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn pod(
    ip: Ipv4Addr,
    ns: &str,
    ns_labels: &[(&str, &str)],
    pod_labels: &[(&str, &str)],
) -> EndpointIdentity {
    EndpointIdentity {
        ip: IpAddr::V4(ip),
        namespace: Some(ns.to_string()),
        namespace_labels: labels(ns_labels),
        pod_labels: labels(pod_labels),
    }
}

fn selector(pairs: &[(&str, &str)]) -> LabelSelector {
    LabelSelector {
        match_labels: labels(pairs),
        match_expressions: Vec::new(),
    }
}

#[test]
fn conformance_default_allow_without_selecting_policies() {
    let web = pod(
        Ipv4Addr::new(10, 244, 0, 10),
        "app",
        &[],
        &[("role", "web")],
    );
    let db = pod(Ipv4Addr::new(10, 244, 0, 11), "app", &[], &[("role", "db")]);
    let engine = NetworkPolicyEngine::new(Vec::new());
    let enforcer = EbpfNetworkPolicyEnforcer::new(512);
    let report = enforcer.sync_policies(&engine, &[web, db], &[(PolicyProtocol::Tcp, 5432)]);
    assert_eq!(report.protected_endpoints, 0);
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 0, 10),
            Ipv4Addr::new(10, 244, 0, 11),
            PolicyProtocol::Tcp,
            5432,
            PolicyDirection::Ingress,
        ),
        PolicyVerdict::Allow
    );
}

#[test]
fn conformance_default_deny_ingress_and_egress_isolation() {
    let a = pod(Ipv4Addr::new(10, 244, 1, 2), "ns-a", &[], &[("app", "a")]);
    let b = pod(Ipv4Addr::new(10, 244, 1, 3), "ns-a", &[], &[("app", "b")]);

    let deny_all = NetworkPolicy {
        name: "deny-all".to_string(),
        namespace: "ns-a".to_string(),
        pod_selector: LabelSelector::default(),
        policy_types: vec![PolicyDirection::Ingress, PolicyDirection::Egress],
        ingress: Vec::new(),
        egress: Vec::new(),
    };
    let engine = NetworkPolicyEngine::new(vec![deny_all]);
    let enforcer = EbpfNetworkPolicyEnforcer::new(512);
    let report = enforcer.sync_policies(
        &engine,
        &[a, b],
        &[(PolicyProtocol::Tcp, 80), (PolicyProtocol::Udp, 53)],
    );
    assert_eq!(report.protected_endpoints, 2);

    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 1, 2),
            Ipv4Addr::new(10, 244, 1, 3),
            PolicyProtocol::Tcp,
            80,
            PolicyDirection::Ingress,
        ),
        PolicyVerdict::Deny
    );
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 1, 2),
            Ipv4Addr::new(10, 244, 1, 3),
            PolicyProtocol::Udp,
            53,
            PolicyDirection::Egress,
        ),
        PolicyVerdict::Deny
    );
}

#[test]
fn conformance_same_namespace_pod_selector_and_port_range() {
    let frontend = pod(
        Ipv4Addr::new(10, 244, 2, 10),
        "prod",
        &[("env", "prod")],
        &[("tier", "frontend")],
    );
    let backend = pod(
        Ipv4Addr::new(10, 244, 2, 11),
        "prod",
        &[("env", "prod")],
        &[("tier", "backend")],
    );
    let intruder = pod(
        Ipv4Addr::new(10, 244, 2, 12),
        "prod",
        &[("env", "prod")],
        &[("tier", "batch")],
    );

    let policy = NetworkPolicy {
        name: "allow-frontend-to-backend".to_string(),
        namespace: "prod".to_string(),
        pod_selector: selector(&[("tier", "backend")]),
        policy_types: vec![PolicyDirection::Ingress],
        ingress: vec![NetworkPolicyIngressRule {
            from: vec![NetworkPolicyPeer {
                pod_selector: Some(selector(&[("tier", "frontend")])),
                namespace_selector: None,
                ip_block: None,
            }],
            ports: vec![NetworkPolicyPort {
                protocol: PolicyProtocol::Tcp,
                port: Some(8080),
                end_port: Some(8082),
            }],
        }],
        egress: Vec::new(),
    };

    let engine = NetworkPolicyEngine::new(vec![policy]);
    let enforcer = EbpfNetworkPolicyEnforcer::new(512);
    enforcer.sync_policies(
        &engine,
        &[frontend, backend, intruder],
        &[
            (PolicyProtocol::Tcp, 8080),
            (PolicyProtocol::Tcp, 8081),
            (PolicyProtocol::Tcp, 8082),
            (PolicyProtocol::Tcp, 8083),
            (PolicyProtocol::Udp, 8080),
        ],
    );

    // Allowed within port range 8080..=8082 over TCP
    for port in [8080, 8081, 8082] {
        assert_eq!(
            enforcer.enforce_packet(
                Ipv4Addr::new(10, 244, 2, 10),
                Ipv4Addr::new(10, 244, 2, 11),
                PolicyProtocol::Tcp,
                port,
                PolicyDirection::Ingress,
            ),
            PolicyVerdict::Allow
        );
    }
    // Denied outside port range or wrong protocol
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 2, 10),
            Ipv4Addr::new(10, 244, 2, 11),
            PolicyProtocol::Tcp,
            8083,
            PolicyDirection::Ingress,
        ),
        PolicyVerdict::Deny
    );
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 2, 10),
            Ipv4Addr::new(10, 244, 2, 11),
            PolicyProtocol::Udp,
            8080,
            PolicyDirection::Ingress,
        ),
        PolicyVerdict::Deny
    );
    // Denied from non-matching pod in same namespace
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 2, 12),
            Ipv4Addr::new(10, 244, 2, 11),
            PolicyProtocol::Tcp,
            8080,
            PolicyDirection::Ingress,
        ),
        PolicyVerdict::Deny
    );
}

#[test]
fn conformance_cross_namespace_and_ipblock_except_rules() {
    let target = pod(
        Ipv4Addr::new(10, 244, 3, 10),
        "payments",
        &[("team", "core")],
        &[("app", "ledger")],
    );
    let allowed_ns_pod = pod(
        Ipv4Addr::new(10, 244, 3, 20),
        "monitoring",
        &[("role", "observability")],
        &[("app", "prometheus")],
    );
    let denied_ns_pod = pod(
        Ipv4Addr::new(10, 244, 3, 21),
        "dev",
        &[("role", "sandbox")],
        &[("app", "prometheus")],
    );

    let policy = NetworkPolicy {
        name: "ledger-ingress-egress".to_string(),
        namespace: "payments".to_string(),
        pod_selector: selector(&[("app", "ledger")]),
        policy_types: vec![PolicyDirection::Ingress, PolicyDirection::Egress],
        ingress: vec![NetworkPolicyIngressRule {
            from: vec![NetworkPolicyPeer {
                // Combined AND: namespaceSelector + podSelector
                namespace_selector: Some(LabelSelector {
                    match_labels: BTreeMap::new(),
                    match_expressions: vec![LabelSelectorRequirement {
                        key: "role".to_string(),
                        operator: "In".to_string(),
                        values: vec!["observability".to_string()],
                    }],
                }),
                pod_selector: Some(selector(&[("app", "prometheus")])),
                ip_block: None,
            }],
            ports: vec![NetworkPolicyPort {
                protocol: PolicyProtocol::Tcp,
                port: Some(9090),
                end_port: None,
            }],
        }],
        egress: vec![NetworkPolicyEgressRule {
            to: vec![NetworkPolicyPeer {
                pod_selector: None,
                namespace_selector: None,
                ip_block: Some(IpBlock {
                    cidr: "198.51.100.0/24".to_string(),
                    except: vec!["198.51.100.64/28".to_string()],
                }),
            }],
            ports: vec![NetworkPolicyPort {
                protocol: PolicyProtocol::Tcp,
                port: Some(443),
                end_port: None,
            }],
        }],
    };

    let engine = NetworkPolicyEngine::new(vec![policy]);
    let enforcer = EbpfNetworkPolicyEnforcer::new(512);
    enforcer.sync_policies(
        &engine,
        &[target, allowed_ns_pod, denied_ns_pod],
        &[(PolicyProtocol::Tcp, 9090), (PolicyProtocol::Tcp, 443)],
    );

    // Cross-namespace AND match succeeds
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 3, 20),
            Ipv4Addr::new(10, 244, 3, 10),
            PolicyProtocol::Tcp,
            9090,
            PolicyDirection::Ingress,
        ),
        PolicyVerdict::Allow
    );
    // Wrong namespace label fails even though pod label matches
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 3, 21),
            Ipv4Addr::new(10, 244, 3, 10),
            PolicyProtocol::Tcp,
            9090,
            PolicyDirection::Ingress,
        ),
        PolicyVerdict::Deny
    );
    // External ipBlock egress allowed outside except range
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 3, 10),
            Ipv4Addr::new(198, 51, 100, 10),
            PolicyProtocol::Tcp,
            443,
            PolicyDirection::Egress,
        ),
        PolicyVerdict::Allow
    );
    // External ipBlock egress denied inside except range
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 3, 10),
            Ipv4Addr::new(198, 51, 100, 70),
            PolicyProtocol::Tcp,
            443,
            PolicyDirection::Egress,
        ),
        PolicyVerdict::Deny
    );
}

#[test]
fn conformance_additive_policies_dynamic_update_and_metrics() {
    let client = pod(Ipv4Addr::new(10, 244, 4, 2), "s", &[], &[("app", "cli")]);
    let server = pod(Ipv4Addr::new(10, 244, 4, 3), "s", &[], &[("app", "srv")]);

    let deny = NetworkPolicy {
        name: "default-deny".to_string(),
        namespace: "s".to_string(),
        pod_selector: selector(&[("app", "srv")]),
        policy_types: vec![PolicyDirection::Ingress],
        ingress: Vec::new(),
        egress: Vec::new(),
    };
    let allow_80 = NetworkPolicy {
        name: "allow-80".to_string(),
        namespace: "s".to_string(),
        pod_selector: selector(&[("app", "srv")]),
        policy_types: vec![PolicyDirection::Ingress],
        ingress: vec![NetworkPolicyIngressRule {
            from: vec![NetworkPolicyPeer {
                pod_selector: Some(selector(&[("app", "cli")])),
                namespace_selector: None,
                ip_block: None,
            }],
            ports: vec![NetworkPolicyPort {
                protocol: PolicyProtocol::Tcp,
                port: Some(80),
                end_port: None,
            }],
        }],
        egress: Vec::new(),
    };

    let mut engine = NetworkPolicyEngine::new(vec![deny, allow_80]);
    let enforcer = EbpfNetworkPolicyEnforcer::new(512);
    let before = ebpf_policy_global_metrics();

    enforcer.sync_policies(
        &engine,
        &[client.clone(), server.clone()],
        &[(PolicyProtocol::Tcp, 80)],
    );
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 4, 2),
            Ipv4Addr::new(10, 244, 4, 3),
            PolicyProtocol::Tcp,
            80,
            PolicyDirection::Ingress,
        ),
        PolicyVerdict::Allow
    );

    // Dynamic policy removal immediately revokes access back to default-deny
    engine.remove("s", "allow-80");
    enforcer.sync_policies(&engine, &[client, server], &[(PolicyProtocol::Tcp, 80)]);
    assert_eq!(
        enforcer.enforce_packet(
            Ipv4Addr::new(10, 244, 4, 2),
            Ipv4Addr::new(10, 244, 4, 3),
            PolicyProtocol::Tcp,
            80,
            PolicyDirection::Ingress,
        ),
        PolicyVerdict::Deny
    );

    let after = ebpf_policy_global_metrics();
    assert!(after.ingress_allow > before.ingress_allow);
    assert!(after.ingress_deny > before.ingress_deny);
    assert!(
        after.syncs_tcx + after.syncs_tc + after.syncs_cgroup_skb + after.syncs_fallback
            > before.syncs_tcx + before.syncs_tc + before.syncs_cgroup_skb + before.syncs_fallback
    );

    // Verify both TC/TCX and cgroup_skb bytecode generators + NetlinkExecutor probe are clean
    assert!(!build_tc_policy_program(1, 2, PolicyDirection::Ingress).is_empty());
    assert!(!build_cgroup_skb_policy_program(1, 2, PolicyDirection::Egress).is_empty());
    let nl_exec = NetlinkExecutor::new();
    #[cfg(target_os = "linux")]
    assert!(nl_exec.has_rtnetlink());
    #[cfg(not(target_os = "linux"))]
    let _ = nl_exec;
}
