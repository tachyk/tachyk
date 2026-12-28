use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verb {
    Get,
    List,
    Watch,
    Put,
    Delete,
    Cluster,
    All,
}

impl Verb {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::List => "list",
            Self::Watch => "watch",
            Self::Put => "put",
            Self::Delete => "delete",
            Self::Cluster => "cluster",
            Self::All => "*",
        }
    }

    #[inline]
    pub fn matches(self, requested: Verb) -> bool {
        self == Self::All || self == requested
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub verbs: Vec<Verb>,
    /// Resource key prefixes (e.g. `"pods/"`, `"services/"`, `"*"`).
    pub resource_prefixes: Vec<String>,
    /// Allowed namespaces (e.g. `"team-a"`, `"*"`).
    pub namespaces: Vec<String>,
}

impl PolicyRule {
    #[inline]
    fn matches(&self, verb: Verb, key: &str, namespace: Option<&str>) -> bool {
        if !self.verbs.iter().any(|v| v.matches(verb)) {
            return false;
        }
        let res_ok = self
            .resource_prefixes
            .iter()
            .any(|p| p == "*" || key.starts_with(p.as_str()));
        if !res_ok {
            return false;
        }
        self.namespaces
            .iter()
            .any(|ns| ns == "*" || namespace.is_some_and(|req_ns| req_ns == ns.as_str()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub rules: Vec<PolicyRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleBinding {
    pub subject: String,
    pub role: String,
}

#[derive(Debug, Default)]
struct CompiledRbac {
    by_subject: HashMap<String, Vec<PolicyRule>>,
}

struct RbacState {
    roles: HashMap<String, Role>,
    bindings: Vec<RoleBinding>,
}

/// Lock-free read, sub-microsecond in-memory RBAC engine.
pub struct RbacEngine {
    compiled: RwLock<Arc<CompiledRbac>>,
    state: RwLock<RbacState>,
}

impl RbacEngine {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            compiled: RwLock::new(Arc::new(CompiledRbac::default())),
            state: RwLock::new(RbacState {
                roles: HashMap::new(),
                bindings: Vec::new(),
            }),
        })
    }

    /// Creates an RBAC engine preloaded with standard `admin` (full access) and `viewer`
    /// (read-only Get/List/Watch/Cluster) roles and bindings.
    pub fn with_default_roles() -> Arc<Self> {
        let eng = Self::new();
        eng.upsert_role(Role {
            name: "admin".to_string(),
            rules: vec![PolicyRule {
                verbs: vec![Verb::All],
                resource_prefixes: vec!["*".to_string()],
                namespaces: vec!["*".to_string()],
            }],
        });
        eng.upsert_role(Role {
            name: "viewer".to_string(),
            rules: vec![PolicyRule {
                verbs: vec![Verb::Get, Verb::List, Verb::Watch, Verb::Cluster],
                resource_prefixes: vec!["*".to_string()],
                namespaces: vec!["*".to_string()],
            }],
        });
        eng.bind(RoleBinding {
            subject: "admin".to_string(),
            role: "admin".to_string(),
        });
        eng.bind(RoleBinding {
            subject: "viewer".to_string(),
            role: "viewer".to_string(),
        });
        eng
    }

    pub fn upsert_role(&self, role: Role) {
        let mut st = self.state.write();
        st.roles.insert(role.name.clone(), role);
        self.recompile_locked(&st);
    }

    pub fn bind(&self, binding: RoleBinding) {
        let mut st = self.state.write();
        st.bindings.push(binding);
        self.recompile_locked(&st);
    }

    fn recompile_locked(&self, st: &RbacState) {
        let mut by_subject: HashMap<String, Vec<PolicyRule>> = HashMap::new();
        for b in &st.bindings {
            if let Some(role) = st.roles.get(&b.role) {
                by_subject
                    .entry(b.subject.clone())
                    .or_default()
                    .extend(role.rules.iter().cloned());
            }
        }
        *self.compiled.write() = Arc::new(CompiledRbac { by_subject });
    }

    /// Evaluates whether `subject` is authorized to perform `verb` on `key` in O(rules),
    /// with zero heap allocations on the hot path.
    #[inline]
    pub fn authorize(&self, subject: &str, verb: Verb, key: &str) -> bool {
        self.authorize_resource(subject, verb, key, extract_namespace(key))
    }

    /// Evaluates whether `subject` is authorized to perform `verb` on `key` with an explicit
    /// optional namespace (used by the Kubernetes HTTP API shim).
    #[inline]
    pub fn authorize_resource(
        &self,
        subject: &str,
        verb: Verb,
        key: &str,
        namespace: Option<&str>,
    ) -> bool {
        let snap = Arc::clone(&self.compiled.read());
        let Some(rules) = snap.by_subject.get(subject) else {
            return false;
        };
        rules.iter().any(|r| r.matches(verb, key, namespace))
    }

    /// Evaluates whether `subject` or any of its `groups` is authorized to perform `verb` on
    /// `key` in `namespace` using a single lock-free RBAC snapshot read.
    #[inline]
    pub fn authorize_identity(
        &self,
        subject: &str,
        groups: &[String],
        verb: Verb,
        key: &str,
        namespace: Option<&str>,
    ) -> bool {
        let snap = Arc::clone(&self.compiled.read());
        if let Some(rules) = snap.by_subject.get(subject)
            && rules.iter().any(|r| r.matches(verb, key, namespace))
        {
            return true;
        }
        groups.iter().any(|group| {
            snap.by_subject
                .get(group.as_str())
                .is_some_and(|rules| rules.iter().any(|r| r.matches(verb, key, namespace)))
        })
    }
}

/// Extracts namespace from standard tachyk resource keys like `pods/<ns>/<name>`,
/// `services/<ns>/<name>`, `deployments/<ns>/<name>`, or `<ns>/<name>`.
#[inline]
fn extract_namespace(key: &str) -> Option<&str> {
    let mut parts = key.split('/');
    let first = parts.next()?;
    let second = parts.next()?;
    if matches!(
        first,
        "pods" | "services" | "deployments" | "configmaps" | "secrets"
    ) {
        if second.is_empty() {
            None
        } else {
            Some(second)
        }
    } else if !first.is_empty() {
        Some(first)
    } else {
        None
    }
}
