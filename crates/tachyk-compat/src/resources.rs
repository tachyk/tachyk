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
    pub has_scale: bool,
    pub short_names: &'static [&'static str],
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
    pub has_scale: bool,
    pub short_names: &'static [&'static str],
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
            has_scale: self.has_scale,
            short_names: self.short_names,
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
        has_scale: false,
        short_names: &["po"],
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
        has_scale: false,
        short_names: &["svc"],
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "replicationcontrollers",
        singular: "replicationcontroller",
        kind: "ReplicationController",
        list_kind: "ReplicationControllerList",
        namespaced: true,
        has_status: true,
        has_scale: true,
        short_names: &["rc"],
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
        has_scale: false,
        short_names: &["cm"],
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
        has_scale: false,
        short_names: &[],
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
        has_scale: false,
        short_names: &["ns"],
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
        has_scale: false,
        short_names: &["no"],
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
        has_scale: false,
        short_names: &["ep"],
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
        has_scale: false,
        short_names: &["ev"],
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
        has_scale: false,
        short_names: &["sa"],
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
        has_scale: false,
        short_names: &["pv"],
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
        has_scale: false,
        short_names: &["pvc"],
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "resourcequotas",
        singular: "resourcequota",
        kind: "ResourceQuota",
        list_kind: "ResourceQuotaList",
        namespaced: true,
        has_status: true,
        has_scale: false,
        short_names: &["quota"],
    },
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "limitranges",
        singular: "limitrange",
        kind: "LimitRange",
        list_kind: "LimitRangeList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &["limits"],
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
        has_scale: true,
        short_names: &["deploy"],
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
        has_scale: true,
        short_names: &["rs"],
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
        has_scale: true,
        short_names: &["sts"],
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
        has_scale: false,
        short_names: &["ds"],
    },
    BuiltinResource {
        group: "apps",
        version: "v1",
        api_version: "apps/v1",
        plural: "controllerrevisions",
        singular: "controllerrevision",
        kind: "ControllerRevision",
        list_kind: "ControllerRevisionList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &[],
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
        has_scale: false,
        short_names: &[],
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
        has_scale: false,
        short_names: &["cj"],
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
        has_scale: false,
        short_names: &["crd", "crds"],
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
        has_scale: false,
        short_names: &[],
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
        has_scale: false,
        short_names: &[],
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
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "admissionregistration.k8s.io",
        version: "v1",
        api_version: "admissionregistration.k8s.io/v1",
        plural: "validatingadmissionpolicybindings",
        singular: "validatingadmissionpolicybinding",
        kind: "ValidatingAdmissionPolicyBinding",
        list_kind: "ValidatingAdmissionPolicyBindingList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "admissionregistration.k8s.io",
        version: "v1",
        api_version: "admissionregistration.k8s.io/v1",
        plural: "mutatingadmissionpolicies",
        singular: "mutatingadmissionpolicy",
        kind: "MutatingAdmissionPolicy",
        list_kind: "MutatingAdmissionPolicyList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "admissionregistration.k8s.io",
        version: "v1",
        api_version: "admissionregistration.k8s.io/v1",
        plural: "mutatingadmissionpolicybindings",
        singular: "mutatingadmissionpolicybinding",
        kind: "MutatingAdmissionPolicyBinding",
        list_kind: "MutatingAdmissionPolicyBindingList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    // admissionregistration.k8s.io/v1beta1
    BuiltinResource {
        group: "admissionregistration.k8s.io",
        version: "v1beta1",
        api_version: "admissionregistration.k8s.io/v1beta1",
        plural: "mutatingadmissionpolicies",
        singular: "mutatingadmissionpolicy",
        kind: "MutatingAdmissionPolicy",
        list_kind: "MutatingAdmissionPolicyList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "admissionregistration.k8s.io",
        version: "v1beta1",
        api_version: "admissionregistration.k8s.io/v1beta1",
        plural: "mutatingadmissionpolicybindings",
        singular: "mutatingadmissionpolicybinding",
        kind: "MutatingAdmissionPolicyBinding",
        list_kind: "MutatingAdmissionPolicyBindingList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    // authentication.k8s.io/v1
    BuiltinResource {
        group: "authentication.k8s.io",
        version: "v1",
        api_version: "authentication.k8s.io/v1",
        plural: "tokenreviews",
        singular: "tokenreview",
        kind: "TokenReview",
        list_kind: "TokenReviewList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    // authorization.k8s.io/v1
    BuiltinResource {
        group: "authorization.k8s.io",
        version: "v1",
        api_version: "authorization.k8s.io/v1",
        plural: "subjectaccessreviews",
        singular: "subjectaccessreview",
        kind: "SubjectAccessReview",
        list_kind: "SubjectAccessReviewList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "authorization.k8s.io",
        version: "v1",
        api_version: "authorization.k8s.io/v1",
        plural: "selfsubjectaccessreviews",
        singular: "selfsubjectaccessreview",
        kind: "SelfSubjectAccessReview",
        list_kind: "SelfSubjectAccessReviewList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "authorization.k8s.io",
        version: "v1",
        api_version: "authorization.k8s.io/v1",
        plural: "localsubjectaccessreviews",
        singular: "localsubjectaccessreview",
        kind: "LocalSubjectAccessReview",
        list_kind: "LocalSubjectAccessReviewList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "authorization.k8s.io",
        version: "v1",
        api_version: "authorization.k8s.io/v1",
        plural: "selfsubjectrulesreviews",
        singular: "selfsubjectrulesreview",
        kind: "SelfSubjectRulesReview",
        list_kind: "SelfSubjectRulesReviewList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    // certificates.k8s.io/v1
    BuiltinResource {
        group: "certificates.k8s.io",
        version: "v1",
        api_version: "certificates.k8s.io/v1",
        plural: "certificatesigningrequests",
        singular: "certificatesigningrequest",
        kind: "CertificateSigningRequest",
        list_kind: "CertificateSigningRequestList",
        namespaced: false,
        has_status: true,
        has_scale: false,
        short_names: &["csr"],
    },
    // certificates.k8s.io/v1beta1
    BuiltinResource {
        group: "certificates.k8s.io",
        version: "v1beta1",
        api_version: "certificates.k8s.io/v1beta1",
        plural: "clustertrustbundles",
        singular: "clustertrustbundle",
        kind: "ClusterTrustBundle",
        list_kind: "ClusterTrustBundleList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "certificates.k8s.io",
        version: "v1beta1",
        api_version: "certificates.k8s.io/v1beta1",
        plural: "podcertificaterequests",
        singular: "podcertificaterequest",
        kind: "PodCertificateRequest",
        list_kind: "PodCertificateRequestList",
        namespaced: true,
        has_status: true,
        has_scale: false,
        short_names: &[],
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
        has_scale: false,
        short_names: &[],
    },
    // policy/v1
    BuiltinResource {
        group: "policy",
        version: "v1",
        api_version: "policy/v1",
        plural: "poddisruptionbudgets",
        singular: "poddisruptionbudget",
        kind: "PodDisruptionBudget",
        list_kind: "PodDisruptionBudgetList",
        namespaced: true,
        has_status: true,
        has_scale: false,
        short_names: &["pdb"],
    },
    // scheduling.k8s.io/v1
    BuiltinResource {
        group: "scheduling.k8s.io",
        version: "v1",
        api_version: "scheduling.k8s.io/v1",
        plural: "priorityclasses",
        singular: "priorityclass",
        kind: "PriorityClass",
        list_kind: "PriorityClassList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &["pc"],
    },
    // coordination.k8s.io/v1
    BuiltinResource {
        group: "coordination.k8s.io",
        version: "v1",
        api_version: "coordination.k8s.io/v1",
        plural: "leases",
        singular: "lease",
        kind: "Lease",
        list_kind: "LeaseList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &[],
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
        has_scale: false,
        short_names: &["netpol"],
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
        has_scale: false,
        short_names: &["gc"],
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
        has_scale: false,
        short_names: &["gtw"],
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
        has_scale: false,
        short_names: &[],
    },
    // Core v1 PodTemplate
    BuiltinResource {
        group: "",
        version: "v1",
        api_version: "v1",
        plural: "podtemplates",
        singular: "podtemplate",
        kind: "PodTemplate",
        list_kind: "PodTemplateList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    // apiregistration.k8s.io/v1
    BuiltinResource {
        group: "apiregistration.k8s.io",
        version: "v1",
        api_version: "apiregistration.k8s.io/v1",
        plural: "apiservices",
        singular: "apiservice",
        kind: "APIService",
        list_kind: "APIServiceList",
        namespaced: false,
        has_status: true,
        has_scale: false,
        short_names: &[],
    },
    // flowcontrol.apiserver.k8s.io/v1
    BuiltinResource {
        group: "flowcontrol.apiserver.k8s.io",
        version: "v1",
        api_version: "flowcontrol.apiserver.k8s.io/v1",
        plural: "flowschemas",
        singular: "flowschema",
        kind: "FlowSchema",
        list_kind: "FlowSchemaList",
        namespaced: false,
        has_status: true,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "flowcontrol.apiserver.k8s.io",
        version: "v1",
        api_version: "flowcontrol.apiserver.k8s.io/v1",
        plural: "prioritylevelconfigurations",
        singular: "prioritylevelconfiguration",
        kind: "PriorityLevelConfiguration",
        list_kind: "PriorityLevelConfigurationList",
        namespaced: false,
        has_status: true,
        has_scale: false,
        short_names: &[],
    },
    // events.k8s.io/v1
    BuiltinResource {
        group: "events.k8s.io",
        version: "v1",
        api_version: "events.k8s.io/v1",
        plural: "events",
        singular: "event",
        kind: "Event",
        list_kind: "EventList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &["ev"],
    },
    // node.k8s.io/v1
    BuiltinResource {
        group: "node.k8s.io",
        version: "v1",
        api_version: "node.k8s.io/v1",
        plural: "runtimeclasses",
        singular: "runtimeclass",
        kind: "RuntimeClass",
        list_kind: "RuntimeClassList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    // certificates.k8s.io/v1 (K8s 1.37/1.38 GA promotions)
    BuiltinResource {
        group: "certificates.k8s.io",
        version: "v1",
        api_version: "certificates.k8s.io/v1",
        plural: "clustertrustbundles",
        singular: "clustertrustbundle",
        kind: "ClusterTrustBundle",
        list_kind: "ClusterTrustBundleList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "certificates.k8s.io",
        version: "v1",
        api_version: "certificates.k8s.io/v1",
        plural: "podcertificaterequests",
        singular: "podcertificaterequest",
        kind: "PodCertificateRequest",
        list_kind: "PodCertificateRequestList",
        namespaced: true,
        has_status: true,
        has_scale: false,
        short_names: &[],
    },
    // storage.k8s.io/v1
    BuiltinResource {
        group: "storage.k8s.io",
        version: "v1",
        api_version: "storage.k8s.io/v1",
        plural: "storageclasses",
        singular: "storageclass",
        kind: "StorageClass",
        list_kind: "StorageClassList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &["sc"],
    },
    BuiltinResource {
        group: "storage.k8s.io",
        version: "v1",
        api_version: "storage.k8s.io/v1",
        plural: "csidrivers",
        singular: "csidriver",
        kind: "CSIDriver",
        list_kind: "CSIDriverList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "storage.k8s.io",
        version: "v1",
        api_version: "storage.k8s.io/v1",
        plural: "volumeattributesclasses",
        singular: "volumeattributesclass",
        kind: "VolumeAttributesClass",
        list_kind: "VolumeAttributesClassList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "storage.k8s.io",
        version: "v1",
        api_version: "storage.k8s.io/v1",
        plural: "csinodes",
        singular: "csinode",
        kind: "CSINode",
        list_kind: "CSINodeList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "storage.k8s.io",
        version: "v1",
        api_version: "storage.k8s.io/v1",
        plural: "csistoragecapacities",
        singular: "csistoragecapacity",
        kind: "CSIStorageCapacity",
        list_kind: "CSIStorageCapacityList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "storage.k8s.io",
        version: "v1",
        api_version: "storage.k8s.io/v1",
        plural: "volumeattachments",
        singular: "volumeattachment",
        kind: "VolumeAttachment",
        list_kind: "VolumeAttachmentList",
        namespaced: false,
        has_status: true,
        has_scale: false,
        short_names: &[],
    },
    // resource.k8s.io/v1 (DRA GA)
    BuiltinResource {
        group: "resource.k8s.io",
        version: "v1",
        api_version: "resource.k8s.io/v1",
        plural: "deviceclasses",
        singular: "deviceclass",
        kind: "DeviceClass",
        list_kind: "DeviceClassList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "resource.k8s.io",
        version: "v1",
        api_version: "resource.k8s.io/v1",
        plural: "resourceclaims",
        singular: "resourceclaim",
        kind: "ResourceClaim",
        list_kind: "ResourceClaimList",
        namespaced: true,
        has_status: true,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "resource.k8s.io",
        version: "v1",
        api_version: "resource.k8s.io/v1",
        plural: "resourceclaimtemplates",
        singular: "resourceclaimtemplate",
        kind: "ResourceClaimTemplate",
        list_kind: "ResourceClaimTemplateList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "resource.k8s.io",
        version: "v1",
        api_version: "resource.k8s.io/v1",
        plural: "resourceslices",
        singular: "resourceslice",
        kind: "ResourceSlice",
        list_kind: "ResourceSliceList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "resource.k8s.io",
        version: "v1",
        api_version: "resource.k8s.io/v1",
        plural: "devicetaintrules",
        singular: "devicetaintrule",
        kind: "DeviceTaintRule",
        list_kind: "DeviceTaintRuleList",
        namespaced: false,
        has_status: true,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "autoscaling",
        version: "v2",
        api_version: "autoscaling/v2",
        plural: "horizontalpodautoscalers",
        singular: "horizontalpodautoscaler",
        kind: "HorizontalPodAutoscaler",
        list_kind: "HorizontalPodAutoscalerList",
        namespaced: true,
        has_status: true,
        has_scale: false,
        short_names: &["hpa"],
    },
    BuiltinResource {
        group: "autoscaling",
        version: "v1",
        api_version: "autoscaling/v1",
        plural: "horizontalpodautoscalers",
        singular: "horizontalpodautoscaler",
        kind: "HorizontalPodAutoscaler",
        list_kind: "HorizontalPodAutoscalerList",
        namespaced: true,
        has_status: true,
        has_scale: false,
        short_names: &["hpa"],
    },
    BuiltinResource {
        group: "storagemigration.k8s.io",
        version: "v1",
        api_version: "storagemigration.k8s.io/v1",
        plural: "storageversionmigrations",
        singular: "storageversionmigration",
        kind: "StorageVersionMigration",
        list_kind: "StorageVersionMigrationList",
        namespaced: false,
        has_status: true,
        has_scale: false,
        short_names: &[],
    },
    // networking.k8s.io/v1 additions
    BuiltinResource {
        group: "networking.k8s.io",
        version: "v1",
        api_version: "networking.k8s.io/v1",
        plural: "ingresses",
        singular: "ingress",
        kind: "Ingress",
        list_kind: "IngressList",
        namespaced: true,
        has_status: true,
        has_scale: false,
        short_names: &["ing"],
    },
    BuiltinResource {
        group: "networking.k8s.io",
        version: "v1",
        api_version: "networking.k8s.io/v1",
        plural: "ingressclasses",
        singular: "ingressclass",
        kind: "IngressClass",
        list_kind: "IngressClassList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "networking.k8s.io",
        version: "v1",
        api_version: "networking.k8s.io/v1",
        plural: "servicecidrs",
        singular: "servicecidr",
        kind: "ServiceCIDR",
        list_kind: "ServiceCIDRList",
        namespaced: false,
        has_status: true,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "networking.k8s.io",
        version: "v1",
        api_version: "networking.k8s.io/v1",
        plural: "ipaddresses",
        singular: "ipaddress",
        kind: "IPAddress",
        list_kind: "IPAddressList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    // rbac.authorization.k8s.io/v1
    BuiltinResource {
        group: "rbac.authorization.k8s.io",
        version: "v1",
        api_version: "rbac.authorization.k8s.io/v1",
        plural: "clusterroles",
        singular: "clusterrole",
        kind: "ClusterRole",
        list_kind: "ClusterRoleList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "rbac.authorization.k8s.io",
        version: "v1",
        api_version: "rbac.authorization.k8s.io/v1",
        plural: "clusterrolebindings",
        singular: "clusterrolebinding",
        kind: "ClusterRoleBinding",
        list_kind: "ClusterRoleBindingList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "rbac.authorization.k8s.io",
        version: "v1",
        api_version: "rbac.authorization.k8s.io/v1",
        plural: "roles",
        singular: "role",
        kind: "Role",
        list_kind: "RoleList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "rbac.authorization.k8s.io",
        version: "v1",
        api_version: "rbac.authorization.k8s.io/v1",
        plural: "rolebindings",
        singular: "rolebinding",
        kind: "RoleBinding",
        list_kind: "RoleBindingList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    // metrics.k8s.io/v1beta1
    BuiltinResource {
        group: "metrics.k8s.io",
        version: "v1beta1",
        api_version: "metrics.k8s.io/v1beta1",
        plural: "nodes",
        singular: "node",
        kind: "NodeMetrics",
        list_kind: "NodeMetricsList",
        namespaced: false,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
    BuiltinResource {
        group: "metrics.k8s.io",
        version: "v1beta1",
        api_version: "metrics.k8s.io/v1beta1",
        plural: "pods",
        singular: "pod",
        kind: "PodMetrics",
        list_kind: "PodMetricsList",
        namespaced: true,
        has_status: false,
        has_scale: false,
        short_names: &[],
    },
];

pub(crate) fn lookup_builtin_resource(group_version: &str, plural: &str) -> Option<ResourceMeta> {
    BUILTIN_RESOURCES
        .iter()
        .find(|r| r.api_version == group_version && r.plural == plural)
        .map(|r| r.to_meta())
}

pub(crate) fn resource_categories(api_version: &str, plural: &str) -> &'static [&'static str] {
    match (api_version, plural) {
        ("v1", "pods" | "services" | "replicationcontrollers")
        | ("apps/v1", "deployments" | "daemonsets" | "replicasets" | "statefulsets")
        | ("batch/v1", "jobs" | "cronjobs")
        | ("autoscaling/v2" | "autoscaling/v1", "horizontalpodautoscalers") => &["all"],
        _ => &[],
    }
}

pub(crate) fn api_resource_entries(meta: &ResourceMeta) -> Vec<Value> {
    let verbs: &[&str] = if meta.api_version == "metrics.k8s.io/v1beta1" {
        &["get", "list"]
    } else {
        &[
            "get",
            "list",
            "watch",
            "create",
            "update",
            "patch",
            "delete",
            "deletecollection",
        ]
    };
    let mut main = json!({
        "name": meta.plural,
        "singularName": meta.singular,
        "namespaced": meta.namespaced,
        "kind": meta.kind,
        "verbs": verbs
    });
    if !meta.short_names.is_empty()
        && let Some(obj) = main.as_object_mut()
    {
        obj.insert("shortNames".to_string(), json!(meta.short_names));
    }
    let categories = resource_categories(&meta.api_version, &meta.plural);
    if !categories.is_empty()
        && let Some(obj) = main.as_object_mut()
    {
        obj.insert("categories".to_string(), json!(categories));
    }
    let mut entries = vec![main];
    if meta.has_status {
        entries.push(json!({
            "name": format!("{}/status", meta.plural),
            "singularName": "",
            "namespaced": meta.namespaced,
            "kind": meta.kind,
            "verbs": ["get", "patch", "update"]
        }));
    }
    if meta.has_scale {
        entries.push(json!({
            "name": format!("{}/scale", meta.plural),
            "singularName": "",
            "namespaced": meta.namespaced,
            "group": "autoscaling",
            "version": "v1",
            "kind": "Scale",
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
        entries.push(json!({
            "name": "pods/eviction",
            "singularName": "",
            "namespaced": true,
            "group": "policy",
            "version": "v1",
            "kind": "Eviction",
            "verbs": ["create"]
        }));
        entries.push(json!({
            "name": "pods/ephemeralcontainers",
            "singularName": "",
            "namespaced": true,
            "kind": "Pod",
            "verbs": ["get", "patch", "update"]
        }));
        entries.push(json!({
            "name": "pods/resize",
            "singularName": "",
            "namespaced": true,
            "kind": "Pod",
            "verbs": ["get", "patch", "update"]
        }));
    }
    if meta.api_version == "v1" && meta.plural == "namespaces" {
        entries.push(json!({
            "name": "namespaces/finalize",
            "singularName": "",
            "namespaced": false,
            "kind": "Namespace",
            "verbs": ["update"]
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
    if meta.api_version == "v1" && meta.plural == "serviceaccounts" {
        entries.push(json!({
            "name": "serviceaccounts/token",
            "singularName": "",
            "namespaced": true,
            "group": "authentication.k8s.io",
            "version": "v1",
            "kind": "TokenRequest",
            "verbs": ["create"]
        }));
    }
    if meta.api_version == "certificates.k8s.io/v1" && meta.plural == "certificatesigningrequests" {
        entries.push(json!({
            "name": "certificatesigningrequests/approval",
            "singularName": "",
            "namespaced": false,
            "kind": "CertificateSigningRequest",
            "verbs": ["get", "patch", "update"]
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
