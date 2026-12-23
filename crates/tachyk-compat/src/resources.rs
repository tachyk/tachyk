use serde_json::{Value, json};
use std::borrow::Cow;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResourceMeta {
    pub api_version: Cow<'static, str>,
    pub plural: Cow<'static, str>,
    pub singular: Cow<'static, str>,
    pub kind: Cow<'static, str>,
    pub list_kind: Cow<'static, str>,
    pub namespaced: bool,
    pub has_status: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct BuiltinResource {
    pub group: &'static str,
    pub version: &'static str,
    pub api_version: &'static str,
    pub plural: &'static str,
    pub singular: &'static str,
    pub kind: &'static str,
    pub list_kind: &'static str,
    pub namespaced: bool,
    pub has_status: bool,
}

impl BuiltinResource {
    pub(crate) fn to_meta(self) -> ResourceMeta {
        ResourceMeta {
            api_version: Cow::Borrowed(self.api_version),
            plural: Cow::Borrowed(self.plural),
            singular: Cow::Borrowed(self.singular),
            kind: Cow::Borrowed(self.kind),
            list_kind: Cow::Borrowed(self.list_kind),
            namespaced: self.namespaced,
            has_status: self.has_status,
        }
    }
}

pub(crate) const BUILTIN_RESOURCES: &[BuiltinResource] = &[
    // Core v1
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "pods",
        singular: "pod",
        kind: "Pod",
        list_kind: "PodList",
        namespaced: true,
        has_status: true,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "services",
        singular: "service",
        kind: "Service",
        list_kind: "ServiceList",
        namespaced: true,
        has_status: true,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "configmaps",
        singular: "configmap",
        kind: "ConfigMap",
        list_kind: "ConfigMapList",
        namespaced: true,
        has_status: false,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "secrets",
        singular: "secret",
        kind: "Secret",
        list_kind: "SecretList",
        namespaced: true,
        has_status: false,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "namespaces",
        singular: "namespace",
        kind: "Namespace",
        list_kind: "NamespaceList",
        namespaced: false,
        has_status: true,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "nodes",
        singular: "node",
        kind: "Node",
        list_kind: "NodeList",
        namespaced: false,
        has_status: true,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "endpoints",
        singular: "endpoints",
        kind: "Endpoints",
        list_kind: "EndpointsList",
        namespaced: true,
        has_status: false,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "events",
        singular: "event",
        kind: "Event",
        list_kind: "EventList",
        namespaced: true,
        has_status: false,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "serviceaccounts",
        singular: "serviceaccount",
        kind: "ServiceAccount",
        list_kind: "ServiceAccountList",
        namespaced: true,
        has_status: false,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "persistentvolumes",
        singular: "persistentvolume",
        kind: "PersistentVolume",
        list_kind: "PersistentVolumeList",
        namespaced: false,
        has_status: true,
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "persistentvolumeclaims",
        singular: "persistentvolumeclaim",
        kind: "PersistentVolumeClaim",
        list_kind: "PersistentVolumeClaimList",
        namespaced: true,
        has_status: true,
    },
    // apps/v1
    BuiltinResource {
        group: "apps",
        version: "v1",
        api_version: "apps/v1",
        plural: "deployments",
        singular: "deployment",
        kind: "Deployment",
        list_kind: "DeploymentList",
        namespaced: true,
        has_status: true,
    },
    BuiltinResource {
        group: "apps",
        version: "v1",
        api_version: "apps/v1",
        plural: "replicasets",
        singular: "replicaset",
        kind: "ReplicaSet",
        list_kind: "ReplicaSetList",
        namespaced: true,
        has_status: true,
    },
    BuiltinResource {
        group: "apps",
        version: "v1",
        api_version: "apps/v1",
        plural: "statefulsets",
        singular: "statefulset",
        kind: "StatefulSet",
        list_kind: "StatefulSetList",
        namespaced: true,
        has_status: true,
    },
    BuiltinResource {
        group: "apps",
        version: "v1",
        api_version: "apps/v1",
        plural: "daemonsets",
        singular: "daemonset",
        kind: "DaemonSet",
        list_kind: "DaemonSetList",
        namespaced: true,
        has_status: true,
    },
    // batch/v1
    BuiltinResource {
        group: "batch",
        version: "v1",
        api_version: "batch/v1",
        plural: "jobs",
        singular: "job",
        kind: "Job",
        list_kind: "JobList",
        namespaced: true,
        has_status: true,
    },
    BuiltinResource {
        group: "batch",
        version: "v1",
        api_version: "batch/v1",
        plural: "cronjobs",
        singular: "cronjob",
        kind: "CronJob",
        list_kind: "CronJobList",
        namespaced: true,
        has_status: true,
    },
    // apiextensions.k8s.io/v1
    BuiltinResource {
        group: "apiextensions.k8s.io",
        version: "v1",
        api_version: "apiextensions.k8s.io/v1",
        plural: "customresourcedefinitions",
        singular: "customresourcedefinition",
        kind: "CustomResourceDefinition",
        list_kind: "CustomResourceDefinitionList",
        namespaced: false,
        has_status: true,
    },
    // admissionregistration.k8s.io/v1
    BuiltinResource {
        group: "admissionregistration.k8s.io",
        version: "v1",
        api_version: "admissionregistration.k8s.io/v1",
        plural: "validatingwebhookconfigurations",
        singular: "validatingwebhookconfiguration",
        kind: "ValidatingWebhookConfiguration",
        list_kind: "ValidatingWebhookConfigurationList",
        namespaced: false,
        has_status: false,
    },
    BuiltinResource {
        group: "admissionregistration.k8s.io",
        version: "v1",
        api_version: "admissionregistration.k8s.io/v1",
        plural: "mutatingwebhookconfigurations",
        singular: "mutatingwebhookconfiguration",
        kind: "MutatingWebhookConfiguration",
        list_kind: "MutatingWebhookConfigurationList",
        namespaced: false,
        has_status: false,
    },
    BuiltinResource {
        group: "admissionregistration.k8s.io",
        version: "v1",
        api_version: "admissionregistration.k8s.io/v1",
        plural: "validatingadmissionpolicies",
        singular: "validatingadmissionpolicy",
        kind: "ValidatingAdmissionPolicy",
        list_kind: "ValidatingAdmissionPolicyList",
        namespaced: false,
        has_status: true,
    },
    // discovery.k8s.io/v1
    BuiltinResource {
        group: "discovery.k8s.io",
        version: "v1",
        api_version: "discovery.k8s.io/v1",
        plural: "endpointslices",
        singular: "endpointslice",
        kind: "EndpointSlice",
        list_kind: "EndpointSliceList",
        namespaced: true,
        has_status: false,
    },
    // networking.k8s.io/v1
    BuiltinResource {
        group: "networking.k8s.io",
        version: "v1",
        api_version: "networking.k8s.io/v1",
        plural: "networkpolicies",
        singular: "networkpolicy",
        kind: "NetworkPolicy",
        list_kind: "NetworkPolicyList",
        namespaced: true,
        has_status: false,
    },
    // gateway.networking.k8s.io/v1
    BuiltinResource {
        group: "gateway.networking.k8s.io",
        version: "v1",
        api_version: "gateway.networking.k8s.io/v1",
        plural: "gatewayclasses",
        singular: "gatewayclass",
        kind: "GatewayClass",
        list_kind: "GatewayClassList",
        namespaced: false,
        has_status: true,
    },
    BuiltinResource {
        group: "gateway.networking.k8s.io",
        version: "v1",
        api_version: "gateway.networking.k8s.io/v1",
        plural: "gateways",
        singular: "gateway",
        kind: "Gateway",
        list_kind: "GatewayList",
        namespaced: true,
        has_status: true,
    },
    BuiltinResource {
        group: "gateway.networking.k8s.io",
        version: "v1",
        api_version: "gateway.networking.k8s.io/v1",
        plural: "httproutes",
        singular: "httproute",
        kind: "HTTPRoute",
        list_kind: "HTTPRouteList",
        namespaced: true,
        has_status: true,
    },
];

pub(crate) fn lookup_builtin_resource(group_version: &str, plural: &str) -> Option<ResourceMeta> {
    BUILTIN_RESOURCES
        .iter()
        .find(|r| r.api_version == group_version && r.plural == plural)
        .map(|r| r.to_meta())
}

pub(crate) fn api_resource_entries(meta: &ResourceMeta) -> Vec<Value> {
    let mut entries = vec![json!({
        "name": meta.plural,
        "singularName": meta.singular,
        "namespaced": meta.namespaced,
        "kind": meta.kind,
        "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]
    })];
    if meta.has_status {
        entries.push(json!({
            "name": format!("{}/status", meta.plural),
            "singularName": "",
            "namespaced": meta.namespaced,
            "kind": meta.kind,
            "verbs": ["get", "patch", "update"]
        }));
    }
    if meta.api_version == "v1" && meta.plural == "pods" {
        entries.push(json!({
            "name": "pods/log",
            "singularName": "",
            "namespaced": true,
            "kind": "Pod",
            "verbs": ["get"]
        }));
        entries.push(json!({
            "name": "pods/exec",
            "singularName": "",
            "namespaced": true,
            "kind": "PodExecOptions",
            "verbs": ["create", "get"]
        }));
        entries.push(json!({
            "name": "pods/attach",
            "singularName": "",
            "namespaced": true,
            "kind": "PodAttachOptions",
            "verbs": ["create", "get"]
        }));
        entries.push(json!({
            "name": "pods/portforward",
            "singularName": "",
            "namespaced": true,
            "kind": "PodPortForwardOptions",
            "verbs": ["create", "get"]
        }));
        entries.push(json!({
            "name": "pods/proxy",
            "singularName": "",
            "namespaced": true,
            "kind": "PodProxyOptions",
            "verbs": ["create", "delete", "get", "patch", "update"]
        }));
    }
    if meta.api_version == "v1" && meta.plural == "services" {
        entries.push(json!({
            "name": "services/proxy",
            "singularName": "",
            "namespaced": true,
            "kind": "ServiceProxyOptions",
            "verbs": ["create", "delete", "get", "patch", "update"]
        }));
    }
    entries
}

pub(crate) fn builtin_resource_list(group_version: &str) -> Option<Value> {
    let mut resources = Vec::new();
    for r in BUILTIN_RESOURCES {
        if r.api_version == group_version {
            resources.extend(api_resource_entries(&r.to_meta()));
        }
    }
    if resources.is_empty() {
        return None;
    }
    Some(json!({
        "kind": "APIResourceList",
        "apiVersion": "v1",
        "groupVersion": group_version,
        "resources": resources
    }))
}

pub(crate) fn builtin_api_groups() -> Vec<Value> {
    let mut seen =
        std::collections::BTreeMap::<&'static str, Vec<(&'static str, &'static str)>>::new();
    for res in BUILTIN_RESOURCES {
        if res.group.is_empty() {
            continue;
        }
        let entry = seen.entry(res.group).or_default();
        if !entry.iter().any(|(gv, _)| *gv == res.api_version) {
            entry.push((res.api_version, res.version));
        }
    }
    seen.into_iter()
        .map(|(group, versions)| {
            let ver_objs: Vec<Value> = versions
                .iter()
                .map(|(gv, v)| json!({ "groupVersion": gv, "version": v }))
                .collect();
            let preferred = ver_objs.first().cloned().unwrap_or(Value::Null);
            json!({
                "name": group,
                "versions": ver_objs,
                "preferredVersion": preferred
            })
        })
        .collect()
}
