//! Failure-domain awareness for Raft HA.
//!
//! Operators declare the failure domain (zone, site, rack, or any other
//! independent failure boundary) of each node with `--failure-domain`.
//! tachyk never queries a cloud metadata service to discover it.
//!
//! Each Raft voter publishes its domain as replicated member metadata under
//! `tachyk/raft/members/<node-id>`, and each node agent records it as the
//! standard node label `topology.kubernetes.io/zone`. `tachyk doctor` and
//! `tachyk status --format json` evaluate whether the voters are spread so
//! that losing one failure domain cannot remove the Raft quorum.

use crate::sec_cli::ClientTlsOpts;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tachyk_api::{Client, Endpoint};
use tachyk_scheduler::Node;
use tachyk_store::{Store, StoreConfig};

/// Standard Kubernetes topology label that carries the failure domain.
pub const ZONE_LABEL: &str = "topology.kubernetes.io/zone";
/// Replicated key prefix of Raft member metadata.
pub const MEMBER_META_PREFIX: &str = "tachyk/raft/members/";
/// File in the data directory that remembers the configured failure domain.
pub const FAILURE_DOMAIN_FILE: &str = "failure-domain";
/// Environment variable read when `--failure-domain` is not given.
pub const FAILURE_DOMAIN_ENV: &str = "TACHYK_FAILURE_DOMAIN";

/// Validates a failure domain against the Kubernetes label value rules
/// (at most 63 characters, alphanumerics, `-`, `_`, `.`,starting and ending alphanumeric).
pub fn validate_failure_domain(value: &str) -> Result<String, String> {
    let v = value.trim();
    if v.is_empty() {
        return Err("failure domain must not be empty".to_string());
    }
    if v.len() > 63 {
        return Err(format!(
            "invalid failure domain '{v}': at most 63 characters are allowed"
        ));
    }
    let ok_char = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.';
    let alnum = |c: char| c.is_ascii_alphanumeric();
    let first = v.chars().next().unwrap_or(' ');
    let last = v.chars().last().unwrap_or(' ');
    if !v.chars().all(ok_char) || !alnum(first) || !alnum(last) {
        return Err(format!(
            "invalid failure domain '{v}': use letters, digits, '-', '_' or '.', starting and ending with a letter or digit (Kubernetes label value rules)"
        ));
    }
    Ok(v.to_string())
}

/// Resolves the failure domain for this process.
///
/// Precedence: explicit `--failure-domain`, then `TACHYK_FAILURE_DOMAIN`,
/// then `<data-dir>/failure-domain` written by an earlier start or by
/// `tachyk join --failure-domain`. No network or metadata lookup is performed.
pub fn resolve_failure_domain(
    flag: Option<&str>,
    data_dir: Option<&Path>,
) -> Result<Option<String>, String> {
    if let Some(v) = flag {
        return validate_failure_domain(v).map(Some);
    }
    if let Ok(v) = std::env::var(FAILURE_DOMAIN_ENV)
        && !v.trim().is_empty()
    {
        return validate_failure_domain(&v).map(Some);
    }
    if let Some(dir) = data_dir
        && let Ok(v) = std::fs::read_to_string(dir.join(FAILURE_DOMAIN_FILE))
        && !v.trim().is_empty()
    {
        return validate_failure_domain(&v).map(Some);
    }
    Ok(None)
}

/// Persists the failure domain in the data directory so restarts keep it.
pub fn persist_failure_domain(data_dir: &Path, domain: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join(FAILURE_DOMAIN_FILE);
    let tmp = data_dir.join(format!("{FAILURE_DOMAIN_FILE}.tmp"));
    std::fs::write(&tmp, format!("{domain}\n"))?;
    std::fs::rename(&tmp, &path)
}

/// Replicated metadata of one Raft member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct MemberMetadata {
    pub node_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
}

pub fn member_meta_key(node_id: u64) -> String {
    format!("{MEMBER_META_PREFIX}{node_id}")
}

/// Starts a background task that writes this member's metadata directly to the
/// local store, which replicates it through Raft. Using the store avoids the
/// native API, so publication also works when that API requires mTLS or RBAC.
/// Retries until the cluster accepts the write (for example while a leader is
/// still being elected).
pub fn spawn_member_metadata_publisher(store: Arc<Store>, meta: MemberMetadata) {
    tokio::spawn(async move {
        let key = member_meta_key(meta.node_id).into_bytes();
        let value = match serde_json::to_vec(&meta) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("warning: cannot encode failure-domain metadata: {e}");
                return;
            }
        };
        let mut delay = std::time::Duration::from_millis(200);
        loop {
            let st = Arc::clone(&store);
            let k = key.clone();
            let v = value.clone();
            let result = tokio::task::spawn_blocking(move || {
                if st.get(&k).is_some_and(|e| e.value.as_ref() == v.as_slice()) {
                    return Ok(());
                }
                st.put(k, v).map(|_| ())
            })
            .await;
            if matches!(result, Ok(Ok(()))) {
                return;
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(std::time::Duration::from_secs(5));
        }
    });
}

/// Records `topology.kubernetes.io/zone=<domain>` on the native node object of
/// `node_name` when it exists. The Kubernetes projection copies native labels.
pub fn label_node_zone(store: &Store, node_name: &str, domain: &str) -> bool {
    let key = tachyk_scheduler::node_key(node_name);
    let Some(entry) = store.get(key.as_bytes()) else {
        return false;
    };
    let Ok(mut node) = Node::decode(&entry.value) else {
        return false;
    };
    if node.labels.get(ZONE_LABEL).map(String::as_str) == Some(domain) {
        return true;
    }
    node.labels
        .insert(ZONE_LABEL.to_string(), domain.to_string());
    // Do not resurrect a deleted node or overwrite a concurrent heartbeat.
    store
        .put_if(key.into_bytes(), node.encode(), |current| {
            current == entry.value.as_ref()
        })
        .unwrap_or(false)
}

/// Waits in the background for the node agent to register, then labels it.
pub fn spawn_node_zone_labeler(store: Arc<Store>, node_name: String, domain: String) {
    tokio::spawn(async move {
        for _ in 0..120 {
            let st = Arc::clone(&store);
            let n = node_name.clone();
            let d = domain.clone();
            if tokio::task::spawn_blocking(move || label_node_zone(&st, &n, &d))
                .await
                .unwrap_or(false)
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
}

/// One Raft voter and its declared failure domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VoterDomain {
    pub node_id: u64,
    pub failure_domain: Option<String>,
}

/// Outcome of the failure-domain spread evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SpreadState {
    /// Voters are spread so no single domain can remove the quorum.
    Spread,
    /// Every voter is in the same failure domain.
    AllInOneDomain,
    /// One failure domain holds enough voters that losing it loses quorum.
    DomainHoldsQuorum,
    /// Not enough voters declare a domain to decide.
    Incomplete,
    /// Fewer than two voters (single-node, no HA).
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpreadEvaluation {
    pub state: SpreadState,
    pub voters: usize,
    pub quorum: usize,
    /// Smallest number of voters in one domain whose loss removes the quorum.
    pub critical_count: usize,
    pub domains: BTreeMap<String, Vec<u64>>,
    pub unknown_voters: Vec<u64>,
    pub message: String,
    pub suggestion: Option<String>,
}

/// Evaluates voter placement across failure domains.
pub fn evaluate_spread(voters: &[VoterDomain]) -> SpreadEvaluation {
    let n = voters.len();
    let quorum = n / 2 + 1;
    // Losing `critical_count` voters leaves fewer than `quorum` voters.
    let critical_count = n.saturating_sub(quorum) + 1;
    let mut domains: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut unknown_voters = Vec::new();
    for v in voters {
        match &v.failure_domain {
            Some(d) => domains.entry(d.clone()).or_default().push(v.node_id),
            None => unknown_voters.push(v.node_id),
        }
    }
    let layout = || {
        let mut parts: Vec<String> = domains
            .iter()
            .map(|(d, ids)| {
                format!(
                    "{d}=[{}]",
                    ids.iter().map(u64::to_string).collect::<Vec<_>>().join(",")
                )
            })
            .collect();
        if !unknown_voters.is_empty() {
            parts.push(format!(
                "unknown=[{}]",
                unknown_voters
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        parts.join(" ")
    };
    let suggestion = Some(format!(
        "place the {n} Raft voters in at least {} different failure domains (zones, sites, or racks) with --failure-domain <domain>, so that losing any one domain leaves at least {quorum} voters",
        if n >= 3 { 3 } else { n.max(1) }
    ));
    let (state, message, suggestion) = if n < 2 {
        (
            SpreadState::NotApplicable,
            format!(
                "{n} Raft voter; failure-domain spread applies to HA clusters with voting peers"
            ),
            None,
        )
    } else if let Some((d, ids)) = domains.iter().find(|(_, ids)| ids.len() >= critical_count) {
        if ids.len() == n {
            (
                SpreadState::AllInOneDomain,
                format!(
                    "all {n} Raft voters are in failure domain '{d}'; losing that domain loses the whole cluster ({})",
                    layout()
                ),
                suggestion,
            )
        } else {
            (
                SpreadState::DomainHoldsQuorum,
                format!(
                    "failure domain '{d}' holds {} of {n} Raft voters; losing it leaves {} voter(s), below the quorum of {quorum} ({})",
                    ids.len(),
                    n - ids.len(),
                    layout()
                ),
                suggestion,
            )
        }
    } else if !unknown_voters.is_empty() {
        (
            SpreadState::Incomplete,
            format!(
                "failure domain unknown for Raft voter(s) {}; spread cannot be verified ({})",
                unknown_voters
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                layout()
            ),
            Some(
                "start every Raft voter with --failure-domain <domain> (or TACHYK_FAILURE_DOMAIN) so its domain is recorded in the Raft member metadata"
                    .to_string(),
            ),
        )
    } else {
        (
            SpreadState::Spread,
            format!(
                "Raft voters are spread across {} failure domains; losing any one domain keeps the quorum of {quorum} ({})",
                domains.len(),
                layout()
            ),
            None,
        )
    };
    SpreadEvaluation {
        state,
        voters: n,
        quorum,
        critical_count,
        domains,
        unknown_voters,
        message,
        suggestion,
    }
}

/// Parsed `tachyk cluster status` summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClusterStatus {
    pub raft: bool,
    pub node_id: Option<u64>,
    pub role: Option<String>,
    pub leader_id: Option<u64>,
    pub peers: Vec<(u64, bool)>,
}

fn field<'a>(summary: &'a str, name: &str) -> Option<&'a str> {
    summary.split_whitespace().find_map(|tok| {
        tok.strip_prefix(name)
            .filter(|_| tok.starts_with(&format!("{name}=")))
            .map(|r| r.trim_start_matches('='))
    })
}

/// Parses the text returned by the `ClusterStatus` API.
pub fn parse_cluster_status(summary: &str) -> ParsedClusterStatus {
    let s = summary.trim();
    if !s.starts_with("mode=raft") {
        return ParsedClusterStatus {
            raft: false,
            node_id: None,
            role: None,
            leader_id: None,
            peers: Vec::new(),
        };
    }
    let peers = s
        .split_once("peers=[")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(list, _)| {
            list.split(',')
                .filter_map(|item| {
                    let (id, state) = item.split_once(':')?;
                    Some((id.trim().parse().ok()?, state.trim() == "up"))
                })
                .collect()
        })
        .unwrap_or_default();
    ParsedClusterStatus {
        raft: true,
        node_id: field(s, "node_id").and_then(|v| v.parse().ok()),
        role: field(s, "role").map(str::to_string),
        leader_id: field(s, "leader").and_then(|v| v.parse().ok()),
        peers,
    }
}

/// Cluster view collected from a live server or a local data directory.
#[derive(Debug, Clone, Default)]
pub struct ClusterView {
    pub cluster_status: Option<String>,
    pub members: BTreeMap<u64, MemberMetadata>,
    pub nodes: Vec<NodeView>,
}

#[derive(Debug, Clone)]
pub struct NodeView {
    pub name: String,
    pub ready: bool,
    pub zone: Option<String>,
}

fn decode_members<'a>(
    entries: impl Iterator<Item = (Vec<u8>, Vec<u8>)> + 'a,
) -> BTreeMap<u64, MemberMetadata> {
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let key = String::from_utf8_lossy(&k);
        let Some(id) = key
            .strip_prefix(MEMBER_META_PREFIX)
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        if let Ok(meta) = serde_json::from_slice::<MemberMetadata>(&v) {
            out.insert(id, meta);
        }
    }
    out
}

fn node_view(value: &[u8]) -> Option<NodeView> {
    let node = Node::decode(value).ok()?;
    Some(NodeView {
        zone: node.labels.get(ZONE_LABEL).cloned(),
        name: node.name,
        ready: node.ready,
    })
}

/// Opens a connection to the native API, using mTLS when credentials are given.
async fn connect(addr: &str, tls: Option<&ClientTlsOpts>) -> Result<Client, String> {
    let ep = Endpoint::parse(addr).map_err(|e| e.to_string())?;
    match tls {
        Some(t) => t.connect(&ep).await.map_err(|e| e.to_string()),
        None => Client::connect(&ep).await.map_err(|e| e.to_string()),
    }
}

/// Collects cluster status, member metadata, and nodes from a live server.
pub async fn collect_remote(
    addr: &str,
    tls: Option<&ClientTlsOpts>,
) -> Result<ClusterView, String> {
    let mut cli = connect(addr, tls).await?;
    let cluster_status = cli.cluster_status().await.map_err(|e| e.to_string())?;
    let members = cli
        .list_prefix(MEMBER_META_PREFIX.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let nodes = cli
        .list_prefix(tachyk_scheduler::NODES_PREFIX)
        .await
        .map_err(|e| e.to_string())?;
    Ok(ClusterView {
        cluster_status: Some(cluster_status),
        members: decode_members(
            members
                .into_iter()
                .map(|e| (e.key.to_vec(), e.value.to_vec())),
        ),
        nodes: nodes.iter().filter_map(|e| node_view(&e.value)).collect(),
    })
}

/// Returns the directory that holds the store files (<data-dir> or <data-dir>/store).
fn storage_dir(data_dir: &Path) -> PathBuf {
    if data_dir.join(tachyk_wal::WAL_FILENAME).is_file() || data_dir.join("raft_log.wal").is_file()
    {
        return data_dir.to_path_buf();
    }
    let nested = data_dir.join("store");
    if nested.join(tachyk_wal::WAL_FILENAME).is_file() || nested.join("raft_log.wal").is_file() {
        return nested;
    }
    data_dir.to_path_buf()
}

/// Collects member metadata and nodes from a local data directory.
pub fn collect_local(data_dir: &Path) -> Result<ClusterView, String> {
    let dir = storage_dir(data_dir);
    // Never create store files as a side effect of a diagnostic read.
    if !dir.join(tachyk_wal::WAL_FILENAME).is_file() {
        return Ok(ClusterView::default());
    }
    let store = Store::open(&dir, StoreConfig::default()).map_err(|e| e.to_string())?;
    let members = store.list_prefix(MEMBER_META_PREFIX.as_bytes());
    let nodes = store.list_prefix(tachyk_scheduler::NODES_PREFIX);
    Ok(ClusterView {
        cluster_status: None,
        members: decode_members(
            members
                .into_iter()
                .map(|e| (e.key.to_vec(), e.value.to_vec())),
        ),
        nodes: nodes.iter().filter_map(|e| node_view(&e.value)).collect(),
    })
}

/// Voters of the cluster as seen from the parsed status, with domains from
/// member metadata.
pub fn voters_from_view(view: &ClusterView) -> Vec<VoterDomain> {
    let mut ids: Vec<u64> = Vec::new();
    if let Some(st) = &view.cluster_status {
        let parsed = parse_cluster_status(st);
        if parsed.raft {
            if let Some(id) = parsed.node_id {
                ids.push(id);
            }
            ids.extend(parsed.peers.iter().map(|(id, _)| *id));
        }
    }
    if ids.is_empty() {
        ids.extend(view.members.keys().copied());
    }
    ids.sort_unstable();
    ids.dedup();
    ids.into_iter()
        .map(|id| VoterDomain {
            node_id: id,
            failure_domain: view.members.get(&id).and_then(|m| m.failure_domain.clone()),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Named conditions for status JSON output
// ---------------------------------------------------------------------------

/// Schema version of the status JSON document.
pub const STATUS_SCHEMA_VERSION: u32 = 1;

/// One named cluster condition, modeled on the Kubernetes condition shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Condition {
    #[serde(rename = "type")]
    pub kind: String,
    /// True, False, or Unknown.
    pub status: String,
    pub reason: String,
    pub message: String,
}

impl Condition {
    fn new(kind: &str, status: &str, reason: &str, message: impl Into<String>) -> Self {
        Self {
            kind: kind.to_string(),
            status: status.to_string(),
            reason: reason.to_string(),
            message: message.into(),
        }
    }
}

/// Certificate summary used by the CertificatesValid condition.
#[derive(Debug, Clone, Default)]
pub struct CertificateSummary {
    pub checked: bool,
    pub total: usize,
    pub expired: Vec<String>,
    pub expiring_soon: Vec<String>,
    pub unparsable: usize,
}

/// Builds the named conditions from a collected cluster view.
pub fn build_conditions(view: &ClusterView, certs: &CertificateSummary) -> Vec<Condition> {
    let mut out = Vec::new();

    // RaftQuorum
    let parsed = view.cluster_status.as_deref().map(parse_cluster_status);
    out.push(match &parsed {
        None => Condition::new(
            "RaftQuorum",
            "Unknown",
            "ClusterStatusUnavailable",
            "Raft status is only available from a running server (use --addr)",
        ),
        Some(p) if !p.raft => Condition::new(
            "RaftQuorum",
            "True",
            "SingleNode",
            "server runs in single-node mode without Raft peers",
        ),
        Some(p) => {
            let voters = p.peers.len() + 1;
            let quorum = voters / 2 + 1;
            match p.leader_id {
                Some(leader) => Condition::new(
                    "RaftQuorum",
                    "True",
                    "LeaderElected",
                    format!("leader {leader} elected; {voters} voter(s), quorum {quorum}"),
                ),
                None => Condition::new(
                    "RaftQuorum",
                    "False",
                    "NoLeader",
                    format!("no Raft leader elected; {voters} voter(s), quorum {quorum}"),
                ),
            }
        }
    });

    // VotersSpreadAcrossFailureDomains
    let voters = voters_from_view(view);
    let single = parsed.as_ref().map(|p| !p.raft).unwrap_or(false);
    out.push(if single {
        Condition::new(
            "VotersSpreadAcrossFailureDomains",
            "True",
            "SingleNode",
            "server runs in single-node mode without Raft peers",
        )
    } else if voters.is_empty() {
        Condition::new(
            "VotersSpreadAcrossFailureDomains",
            "Unknown",
            "VotersUnknown",
            "Raft voter list is not available (use --addr against a running server)",
        )
    } else {
        let e = evaluate_spread(&voters);
        let (status, reason) = match e.state {
            SpreadState::Spread => ("True", "VotersSpread"),
            SpreadState::NotApplicable => ("True", "SingleVoter"),
            SpreadState::AllInOneDomain => ("False", "AllVotersInOneFailureDomain"),
            SpreadState::DomainHoldsQuorum => ("False", "FailureDomainHoldsQuorum"),
            SpreadState::Incomplete => ("Unknown", "FailureDomainsIncomplete"),
        };
        let message = match &e.suggestion {
            Some(s) => format!("{}; suggestion: {s}", e.message),
            None => e.message.clone(),
        };
        Condition::new("VotersSpreadAcrossFailureDomains", status, reason, message)
    });

    // NodesReady
    out.push(if view.nodes.is_empty() {
        Condition::new(
            "NodesReady",
            "Unknown",
            "NoNodesRegistered",
            "no nodes are registered in the cluster",
        )
    } else {
        let not_ready: Vec<&str> = view
            .nodes
            .iter()
            .filter(|n| !n.ready)
            .map(|n| n.name.as_str())
            .collect();
        if not_ready.is_empty() {
            Condition::new(
                "NodesReady",
                "True",
                "AllNodesReady",
                format!("{} node(s) ready", view.nodes.len()),
            )
        } else {
            Condition::new(
                "NodesReady",
                "False",
                "NodesNotReady",
                format!(
                    "{} of {} node(s) not ready: {}",
                    not_ready.len(),
                    view.nodes.len(),
                    not_ready.join(", ")
                ),
            )
        }
    });

    // CertificatesValid
    out.push(if !certs.checked {
        Condition::new(
            "CertificatesValid",
            "Unknown",
            "CertificateDirectoryUnavailable",
            "no certificate directory found (pass --data-dir <dir> with a pki/ subdirectory)",
        )
    } else if !certs.expired.is_empty() {
        Condition::new(
            "CertificatesValid",
            "False",
            "CertificateExpired",
            format!("expired certificate(s): {}", certs.expired.join(", ")),
        )
    } else if certs.unparsable > 0 {
        Condition::new(
            "CertificatesValid",
            "False",
            "CertificateUnreadable",
            format!("{} certificate file(s) cannot be parsed", certs.unparsable),
        )
    } else if !certs.expiring_soon.is_empty() {
        Condition::new(
            "CertificatesValid",
            "True",
            "CertificateExpiringSoon",
            format!(
                "{} certificate(s) valid; expiring soon: {}",
                certs.total,
                certs.expiring_soon.join(", ")
            ),
        )
    } else {
        Condition::new(
            "CertificatesValid",
            "True",
            "CertificatesValid",
            format!("{} certificate(s) valid", certs.total),
        )
    });

    out
}

/// Summarizes certificates in <data-dir>/pki for the CertificatesValid condition.
pub fn certificate_summary(data_dir: &Path) -> CertificateSummary {
    let pki = data_dir.join("pki");
    if !pki.is_dir() {
        return CertificateSummary::default();
    }
    let (certs, errors) = crate::doctor_cli::collect_certificates(data_dir);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut summary = CertificateSummary {
        checked: true,
        total: certs.len(),
        unparsable: errors.len(),
        ..Default::default()
    };
    for c in certs {
        if c.not_after_unix <= now || c.not_before_unix > now {
            summary.expired.push(c.file.clone());
        } else if c.days_remaining < crate::doctor_cli::CERT_WARN_DAYS {
            summary.expiring_soon.push(c.file.clone());
        }
    }
    summary
}

/// Prints the JSON status document with named conditions.
pub async fn run_status_json(
    addr: Option<&str>,
    data_dir: &Path,
    read_local_data_dir: bool,
    tls: &ClientTlsOpts,
) -> Result<(), Box<dyn std::error::Error>> {
    let (label, store_status, view) = if let Some(addr) = addr {
        let mut client = connect(addr, Some(tls)).await?;
        let st = client.status().await?;
        let view = collect_remote(addr, Some(tls)).await?;
        (addr.to_string(), st, view)
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        let st = store.status();
        drop(store);
        let view = collect_local(data_dir)?;
        (data_dir.display().to_string(), st, view)
    };
    let certs = if read_local_data_dir {
        certificate_summary(data_dir)
    } else {
        CertificateSummary::default()
    };
    let conditions = build_conditions(&view, &certs);
    let voters = voters_from_view(&view);
    let doc = serde_json::json!({
        "schemaVersion": STATUS_SCHEMA_VERSION,
        "kind": "TachykStatus",
        "tachykVersion": env!("CARGO_PKG_VERSION"),
        "target": label,
        "store": {
            "revision": store_status.revision,
            "durableRevision": store_status.durable_revision,
            "liveKeys": store_status.live_keys,
            "shards": store_status.shard_count,
            "walBytes": store_status.wal_bytes,
            "snapshotRevision": store_status.snapshot_revision,
        },
        "raft": view.cluster_status.as_deref().map(|s| {
            let p = parse_cluster_status(s);
            serde_json::json!({
                "mode": if p.raft { "raft" } else { "single-node" },
                "nodeId": p.node_id,
                "role": p.role,
                "leaderId": p.leader_id,
            })
        }),
        "voters": voters,
        "nodes": view
            .nodes
            .iter()
            .map(|n| serde_json::json!({
                "name": n.name,
                "ready": n.ready,
                "failureDomain": n.zone,
            }))
            .collect::<Vec<_>>(),
        "conditions": conditions,
    });
    println!("{}", serde_json::to_string_pretty(&doc)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(pairs: &[(u64, Option<&str>)]) -> Vec<VoterDomain> {
        pairs
            .iter()
            .map(|(id, d)| VoterDomain {
                node_id: *id,
                failure_domain: d.map(str::to_string),
            })
            .collect()
    }

    #[test]
    fn spread_a_a_b_warns_majority() {
        let e = evaluate_spread(&v(&[(1, Some("a")), (2, Some("a")), (3, Some("b"))]));
        assert_eq!(e.state, SpreadState::DomainHoldsQuorum);
        assert!(e.message.contains("holds 2 of 3"), "{}", e.message);
        assert!(e.suggestion.is_some());
    }

    #[test]
    fn spread_a_b_c_is_ok() {
        let e = evaluate_spread(&v(&[(1, Some("a")), (2, Some("b")), (3, Some("c"))]));
        assert_eq!(e.state, SpreadState::Spread);
        assert!(e.suggestion.is_none());
    }

    #[test]
    fn spread_all_same_warns() {
        let e = evaluate_spread(&v(&[(1, Some("a")), (2, Some("a")), (3, Some("a"))]));
        assert_eq!(e.state, SpreadState::AllInOneDomain);
    }

    #[test]
    fn four_voters_two_in_one_domain_loses_quorum() {
        // 4 voters need 3 for quorum; losing 2 leaves 2.
        let e = evaluate_spread(&v(&[
            (1, Some("a")),
            (2, Some("a")),
            (3, Some("b")),
            (4, Some("c")),
        ]));
        assert_eq!(e.critical_count, 2);
        assert_eq!(e.state, SpreadState::DomainHoldsQuorum);
    }

    #[test]
    fn five_voters_two_per_domain_is_ok() {
        let e = evaluate_spread(&v(&[
            (1, Some("a")),
            (2, Some("a")),
            (3, Some("b")),
            (4, Some("b")),
            (5, Some("c")),
        ]));
        assert_eq!(e.critical_count, 3);
        assert_eq!(e.state, SpreadState::Spread);
    }

    #[test]
    fn unknown_domains_are_incomplete_unless_majority_proven() {
        let e = evaluate_spread(&v(&[(1, Some("a")), (2, None), (3, Some("b"))]));
        assert_eq!(e.state, SpreadState::Incomplete);
        let e = evaluate_spread(&v(&[(1, Some("a")), (2, Some("a")), (3, None)]));
        assert_eq!(e.state, SpreadState::DomainHoldsQuorum);
        let e = evaluate_spread(&v(&[(1, None)]));
        assert_eq!(e.state, SpreadState::NotApplicable);
    }

    #[test]
    fn validates_label_values() {
        assert_eq!(validate_failure_domain(" zone-a ").unwrap(), "zone-a");
        assert!(validate_failure_domain("").is_err());
        assert!(validate_failure_domain("-bad").is_err());
        assert!(validate_failure_domain("bad domain").is_err());
        assert!(validate_failure_domain(&"a".repeat(64)).is_err());
    }

    #[test]
    fn parses_cluster_status_summary() {
        let p = parse_cluster_status(
            "mode=raft node_id=2 role=follower term=4 leader=1 commit=10 applied=10 last_log=10 snapshot=0 peers=[1:up,3:down]",
        );
        assert!(p.raft);
        assert_eq!(p.node_id, Some(2));
        assert_eq!(p.role.as_deref(), Some("follower"));
        assert_eq!(p.leader_id, Some(1));
        assert_eq!(p.peers, vec![(1, true), (3, false)]);
        let p = parse_cluster_status(
            "mode=raft node_id=1 role=leader term=1 leader=none commit=0 applied=0 last_log=0 snapshot=0 peers=[]",
        );
        assert_eq!(p.leader_id, None);
        assert!(p.peers.is_empty());
        assert!(!parse_cluster_status("mode=single-node").raft);
    }

    #[test]
    fn resolves_from_data_dir_file() {
        let dir = tempfile::tempdir().unwrap();
        persist_failure_domain(dir.path(), "rack-7").unwrap();
        // Only meaningful when the env var is unset in the test environment.
        if std::env::var_os(FAILURE_DOMAIN_ENV).is_none() {
            assert_eq!(
                resolve_failure_domain(None, Some(dir.path())).unwrap(),
                Some("rack-7".to_string())
            );
        }
        assert_eq!(
            resolve_failure_domain(Some("zone-b"), Some(dir.path())).unwrap(),
            Some("zone-b".to_string())
        );
    }
}
