//! Two-phase zero-downtime cluster and Cell CA rotation.
//!
//! Rotation follows a two-phase lifecycle so active mTLS connections between API servers,
//! node agents, Raft peers, and admin kubeconfigs never drop:
//!
//! 1. **Phase 1 (`start` / `Prepared`)**: generates a fresh Root CA, publishes a combined
//!    trust bundle containing both the new and previous CAs to `ca.crt`, switches `ca.key`
//!    to the new CA, and reissues leaf certificates from the new CA. Live components
//!    hot-reload the dual-CA bundle and new leaf certificates without interrupting traffic.
//! 2. **Phase 2 (`complete` / `Completed`)**: verifies that all reported nodes and local
//!    leaf certificates have transitioned to the new CA (unless `--force` is specified),
//!    removes the retired CA from `ca.crt`, and purges the retired CA key material.

use crate::certs::{SecurityError, aws_lc_rs_provider, build_ca_params, extract_cn_from_der};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Raft-replicated store key holding the cluster CA rotation state JSON.
pub const CLUSTER_CA_ROTATION_STATE_KEY: &str = "/tachyk/pki/ca-rotation/state";

/// Raft-replicated store key prefix holding per-node/component CA rotation reports.
pub const CLUSTER_CA_ROTATION_NODES_PREFIX: &str = "/tachyk/pki/ca-rotation/nodes/";

/// Local mirror file inside `ca_dir` for offline inspection and `tachyk doctor`.
pub const CA_ROTATION_STATE_FILE: &str = "ca-rotation-state.json";

/// Threshold (24 hours) after which an unfinished phase-1 CA rotation triggers a doctor warning.
pub const CA_ROTATION_STALE_SECS: u64 = 86_400;

/// Returns the store key for a specific Cell's CA rotation state.
pub fn cell_ca_rotation_state_key(cell_name: &str) -> String {
    format!("/tachyk/cells/{cell_name}/pki/ca-rotation/state")
}

/// Returns the store key prefix for a specific Cell's per-component CA rotation reports.
pub fn cell_ca_rotation_nodes_prefix(cell_name: &str) -> String {
    format!("/tachyk/cells/{cell_name}/pki/ca-rotation/nodes/")
}

/// Returns the store key for a single node/component CA status report.
pub fn node_ca_status_key(prefix: &str, node_id: &str, component: &str) -> String {
    format!("{prefix}{node_id}/{component}")
}

/// Two-phase CA rotation lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CaRotationPhase {
    /// No rotation has been started yet.
    #[default]
    Idle,
    /// Phase 1 active: trust bundle contains both old and new CA; leafs reissued from new CA.
    Prepared,
    /// Phase 2 complete: old CA removed from trust bundle; only the new CA is trusted.
    Completed,
}

impl CaRotationPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Prepared => "prepared",
            Self::Completed => "completed",
        }
    }
}

impl fmt::Display for CaRotationPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata summary of a single CA certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaCertSummary {
    /// Lowercase hex SHA-256 fingerprint of the DER-encoded certificate.
    pub fingerprint_sha256: String,
    /// Common Name extracted from the certificate subject (if available).
    pub subject: String,
}

/// Per-node / per-component CA rotation adoption status reported to the Raft store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCaStatus {
    pub node_id: String,
    pub component: String,
    pub trusts_new_ca: bool,
    pub using_new_leaf: bool,
    pub leaf_issuer_fingerprint: Option<String>,
    pub bundle_fingerprints: Vec<String>,
    pub reported_at_unix: u64,
}

/// Inspection result for a single leaf certificate file on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalLeafStatus {
    pub file: String,
    pub signed_by_new_ca: bool,
    pub signed_by_old_ca: bool,
}

/// Persistent two-phase CA rotation state stored in Raft and mirrored in `ca_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaRotationState {
    pub scope: String,
    pub phase: CaRotationPhase,
    pub generation: u64,
    pub started_at_unix: Option<u64>,
    pub completed_at_unix: Option<u64>,
    pub old_ca: Option<CaCertSummary>,
    pub new_ca: Option<CaCertSummary>,
    pub active_bundle_fingerprints: Vec<String>,
    #[serde(default)]
    pub nodes: BTreeMap<String, NodeCaStatus>,
}

impl CaRotationState {
    pub fn idle(scope: impl Into<String>) -> Self {
        Self {
            scope: scope.into(),
            phase: CaRotationPhase::Idle,
            generation: 0,
            started_at_unix: None,
            completed_at_unix: None,
            old_ca: None,
            new_ca: None,
            active_bundle_fingerprints: Vec::new(),
            nodes: BTreeMap::new(),
        }
    }

    /// Merges per-node status records into this state snapshot.
    pub fn merge_node_statuses(&mut self, statuses: impl IntoIterator<Item = NodeCaStatus>) {
        for status in statuses {
            let key = format!("{}/{}", status.node_id, status.component);
            self.nodes.insert(key, status);
        }
    }
}

/// Detailed status report produced by `inspect_ca_rotation_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaRotationStatusReport {
    pub state: CaRotationState,
    pub on_disk_bundle_fingerprints: Vec<String>,
    pub local_leafs: Vec<LocalLeafStatus>,
    pub ready_to_complete: bool,
    pub blocking_reasons: Vec<String>,
}

/// Computes the lowercase hex SHA-256 fingerprint of raw DER certificate bytes.
pub fn cert_der_sha256_hex(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parses all PEM-encoded X.509 certificates in `pem` into summaries and raw PEM blocks.
pub fn parse_ca_bundle_pem(pem: &str) -> Result<Vec<(CaCertSummary, String)>, SecurityError> {
    let ders = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SecurityError::Pem(e.to_string()))?;
    if ders.is_empty() {
        return Err(SecurityError::MissingCert);
    }

    let mut out = Vec::with_capacity(ders.len());
    for der in ders {
        let fp = cert_der_sha256_hex(der.as_ref());
        let subject = extract_cn_from_der(der.as_ref()).unwrap_or_else(|| "unknown".to_string());
        let block = encode_cert_pem(der.as_ref());
        out.push((
            CaCertSummary {
                fingerprint_sha256: fp,
                subject,
            },
            block,
        ));
    }
    Ok(out)
}

/// Combines `primary_pem` and `secondary_pem` into a deduplicated PEM trust bundle,
/// preserving order with `primary_pem` entries first.
pub fn combine_ca_bundles(primary_pem: &str, secondary_pem: &str) -> Result<String, SecurityError> {
    let mut entries = parse_ca_bundle_pem(primary_pem)?;
    let secondary = parse_ca_bundle_pem(secondary_pem)?;
    let mut seen: HashSet<String> = entries
        .iter()
        .map(|(s, _)| s.fingerprint_sha256.clone())
        .collect();

    for (summary, block) in secondary {
        if seen.insert(summary.fingerprint_sha256.clone()) {
            entries.push((summary, block));
        }
    }

    let mut combined = String::new();
    for (_, block) in entries {
        combined.push_str(&block);
        if !combined.ends_with('\n') {
            combined.push('\n');
        }
    }
    Ok(combined)
}

/// Removes the CA certificate matching `fingerprint_to_remove` from `bundle_pem`.
///
/// Refuses to produce an empty trust bundle.
pub fn remove_ca_from_bundle(
    bundle_pem: &str,
    fingerprint_to_remove: &str,
) -> Result<String, SecurityError> {
    let entries = parse_ca_bundle_pem(bundle_pem)?;
    let retained: Vec<_> = entries
        .into_iter()
        .filter(|(s, _)| s.fingerprint_sha256 != fingerprint_to_remove)
        .collect();
    if retained.is_empty() {
        return Err(SecurityError::CaRotation(
            "refusing to remove the last remaining CA from the trust bundle".to_string(),
        ));
    }
    let mut out = String::new();
    for (_, block) in retained {
        out.push_str(&block);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    Ok(out)
}

/// Cryptographically verifies whether the first certificate in `leaf_pem` was signed by `ca_pem`.
pub fn verify_leaf_signed_by_ca(leaf_pem: &str, ca_pem: &str) -> Result<bool, SecurityError> {
    let leaf_certs = CertificateDer::pem_slice_iter(leaf_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SecurityError::Pem(e.to_string()))?;
    let Some(leaf) = leaf_certs.first() else {
        return Err(SecurityError::MissingCert);
    };

    let ca_certs = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SecurityError::Pem(e.to_string()))?;
    if ca_certs.is_empty() {
        return Err(SecurityError::MissingCert);
    }

    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots.add(c)?;
    }
    let roots = Arc::new(roots);
    let provider = aws_lc_rs_provider();
    let now = UnixTime::now();

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
            .build()
            .map_err(|e| SecurityError::Verifier(e.to_string()))?;
    if client_verifier.verify_client_cert(leaf, &[], now).is_ok() {
        return Ok(true);
    }

    let server_verifier = WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|e| SecurityError::Verifier(e.to_string()))?;
    if let Ok(sni) = ServerName::try_from("localhost")
        && server_verifier
            .verify_server_cert(leaf, &[], &sni, &[], now)
            .is_ok()
    {
        return Ok(true);
    }

    Ok(false)
}

/// Evaluates a node's live CA adoption status by inspecting its on-disk `ca.crt` and leaf cert
/// against the current `CaRotationState`.
pub fn evaluate_node_ca_status(
    node_id: &str,
    component: &str,
    ca_path: &Path,
    leaf_cert_path: &Path,
    state: Option<&CaRotationState>,
) -> Result<NodeCaStatus, SecurityError> {
    let bundle_pem = fs::read_to_string(ca_path)?;
    let bundle_entries = parse_ca_bundle_pem(&bundle_pem)?;
    let bundle_fingerprints: Vec<String> = bundle_entries
        .iter()
        .map(|(s, _)| s.fingerprint_sha256.clone())
        .collect();

    let leaf_pem = fs::read_to_string(leaf_cert_path)?;
    let mut leaf_issuer_fingerprint = None;
    for (summary, ca_block) in &bundle_entries {
        if verify_leaf_signed_by_ca(&leaf_pem, ca_block)? {
            leaf_issuer_fingerprint = Some(summary.fingerprint_sha256.clone());
            break;
        }
    }

    let (trusts_new_ca, using_new_leaf) = match state.and_then(|s| s.new_ca.as_ref()) {
        Some(new_ca) => {
            let trusts = bundle_fingerprints.contains(&new_ca.fingerprint_sha256);
            let using =
                leaf_issuer_fingerprint.as_deref() == Some(new_ca.fingerprint_sha256.as_str());
            (trusts, using)
        }
        None => (true, leaf_issuer_fingerprint.is_some()),
    };

    Ok(NodeCaStatus {
        node_id: node_id.to_string(),
        component: component.to_string(),
        trusts_new_ca,
        using_new_leaf,
        leaf_issuer_fingerprint,
        bundle_fingerprints,
        reported_at_unix: now_unix(),
    })
}

/// Loads the local `ca-rotation-state.json` mirror from `ca_dir`, if present.
pub fn load_local_rotation_state(ca_dir: &Path) -> Result<Option<CaRotationState>, SecurityError> {
    let path = ca_dir.join(CA_ROTATION_STATE_FILE);
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)?;
    let parsed: CaRotationState = serde_json::from_str(&raw)
        .map_err(|e| SecurityError::CaRotation(format!("parse rotation state: {e}")))?;
    Ok(Some(parsed))
}

/// Persists `state` atomically to `<ca_dir>/ca-rotation-state.json`.
pub fn save_local_rotation_state(
    ca_dir: &Path,
    state: &CaRotationState,
) -> Result<(), SecurityError> {
    let raw = serde_json::to_vec_pretty(state)
        .map_err(|e| SecurityError::CaRotation(format!("serialize rotation state: {e}")))?;
    atomic_write_file(&ca_dir.join(CA_ROTATION_STATE_FILE), &raw, false)
}

/// Phase 1: generates a new Root CA, publishes `new + old` to `ca.crt`, updates `ca.key`,
/// and reissues leaf certificates in `ca_dir` from the new CA.
/// Phase 1a: generates a new Root CA and publishes the `new + old` trust bundle to `ca.crt`,
/// switches `ca.key` to the new CA, and records the prepared state. Leaf certificates are left
/// unchanged until [`reissue_ca_rotation_leafs`] is called.
pub fn prepare_ca_rotation(
    ca_dir: &Path,
    scope: &str,
    existing_state: Option<&CaRotationState>,
) -> Result<CaRotationState, SecurityError> {
    if let Some(st) = existing_state
        && st.phase == CaRotationPhase::Prepared
    {
        return Err(SecurityError::CaRotation(
            "CA rotation is already in phase 1 (prepared); complete the active rotation before starting a new one"
                .to_string(),
        ));
    }

    let ca_crt_path = ca_dir.join("ca.crt");
    let ca_key_path = ca_dir.join("ca.key");
    if !ca_crt_path.is_file() || !ca_key_path.is_file() {
        return Err(SecurityError::CaRotation(format!(
            "PKI directory {} must contain ca.crt and ca.key",
            ca_dir.display()
        )));
    }

    let old_ca_pem = fs::read_to_string(&ca_crt_path)?;
    let old_ca_key_pem = fs::read_to_string(&ca_key_path)?;
    let old_entries = parse_ca_bundle_pem(&old_ca_pem)?;
    let (old_ca_summary, old_ca_block) = old_entries[0].clone();

    atomic_write_file(&ca_dir.join("ca-old.crt"), old_ca_block.as_bytes(), false)?;
    atomic_write_file(&ca_dir.join("ca-old.key"), old_ca_key_pem.as_bytes(), true)?;

    let ca_params = build_ca_params();
    let new_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let new_ca_cert = ca_params.self_signed(&new_ca_key)?;
    let new_ca_pem = new_ca_cert.pem();
    let new_ca_key_pem = new_ca_key.serialize_pem();
    let new_entries = parse_ca_bundle_pem(&new_ca_pem)?;
    let new_ca_summary = new_entries[0].0.clone();

    atomic_write_file(&ca_dir.join("ca-new.crt"), new_ca_pem.as_bytes(), false)?;
    atomic_write_file(&ca_dir.join("ca-new.key"), new_ca_key_pem.as_bytes(), true)?;

    // Publish the dual-CA trust bundle before reissuing leaf certs so live peers trust both CAs first.
    let combined_bundle = combine_ca_bundles(&new_ca_pem, &old_ca_block)?;
    atomic_write_file(&ca_crt_path, combined_bundle.as_bytes(), false)?;
    atomic_write_file(&ca_key_path, new_ca_key_pem.as_bytes(), true)?;

    // Leaf certificates are reissued separately (see `reissue_ca_rotation_leafs`) so live
    // components can load the dual-CA trust bundle before any new-CA leaf is presented.

    let active_bundle_fingerprints = parse_ca_bundle_pem(&combined_bundle)?
        .into_iter()
        .map(|(s, _)| s.fingerprint_sha256)
        .collect();

    let next_gen = existing_state.map_or(1, |s| s.generation + 1);
    let state = CaRotationState {
        scope: scope.to_string(),
        phase: CaRotationPhase::Prepared,
        generation: next_gen,
        started_at_unix: Some(now_unix()),
        completed_at_unix: None,
        old_ca: Some(old_ca_summary),
        new_ca: Some(new_ca_summary),
        active_bundle_fingerprints,
        nodes: BTreeMap::new(),
    };
    save_local_rotation_state(ca_dir, &state)?;
    Ok(state)
}

/// Phase 1: generates a new Root CA, publishes the dual-CA trust bundle, and reissues all
/// leaf certificates from the new CA in one step. Suitable for offline PKI directories; live
/// clusters should publish the bundle first ([`prepare_ca_rotation`]), wait until every node
/// trusts both CAs, and only then call [`reissue_ca_rotation_leafs`].
pub fn start_ca_rotation(
    ca_dir: &Path,
    scope: &str,
    existing_state: Option<&CaRotationState>,
    extra_server_ips: &[IpAddr],
) -> Result<CaRotationState, SecurityError> {
    let state = prepare_ca_rotation(ca_dir, scope, existing_state)?;
    reissue_ca_rotation_leafs(ca_dir, extra_server_ips)?;
    Ok(state)
}

/// Reissues every leaf certificate in `ca_dir` (`server.crt` and all client certificates)
/// from the new CA staged by [`prepare_ca_rotation`] (`ca-new.key`).
pub fn reissue_ca_rotation_leafs(
    ca_dir: &Path,
    extra_server_ips: &[IpAddr],
) -> Result<(), SecurityError> {
    let key_path = ca_dir.join("ca-new.key");
    if !key_path.is_file() {
        return Err(SecurityError::CaRotation(format!(
            "no staged new CA key at {}; run 'tachyk cert rotate-ca start' first",
            key_path.display()
        )));
    }
    let pem = fs::read_to_string(&key_path)?;
    let key = KeyPair::from_pem(&pem)?;
    reissue_pki_leafs(ca_dir, &key, extra_server_ips)
}

/// Evaluates a node's CA adoption from the trust bundle and leaf certificate the node has
/// actually loaded into memory (not merely what is present on disk).
pub fn evaluate_loaded_node_ca_status(
    node_id: &str,
    component: &str,
    ca_dir: &Path,
    loaded_bundle_fingerprints: Vec<String>,
    loaded_leaf_der: &[u8],
    state: Option<&CaRotationState>,
) -> Result<NodeCaStatus, SecurityError> {
    let loaded_leaf_pem = encode_cert_pem(loaded_leaf_der);
    let mut candidates: Vec<(String, String)> = Vec::new();
    if let Some(st) = state {
        for (file, summary) in [
            ("ca-new.crt", st.new_ca.as_ref()),
            ("ca-old.crt", st.old_ca.as_ref()),
        ] {
            if let Some(sum) = summary
                && let Some(pem) = load_ca_pem_by_role(ca_dir, file, Some(sum))?
            {
                candidates.push((sum.fingerprint_sha256.clone(), pem));
            }
        }
    }
    let bundle_path = ca_dir.join("ca.crt");
    if bundle_path.is_file() {
        for (sum, pem) in parse_ca_bundle_pem(&fs::read_to_string(&bundle_path)?)? {
            if !candidates
                .iter()
                .any(|(fp, _)| *fp == sum.fingerprint_sha256)
            {
                candidates.push((sum.fingerprint_sha256, pem));
            }
        }
    }
    let mut leaf_issuer_fingerprint = None;
    for (fp, ca_pem) in &candidates {
        if verify_leaf_signed_by_ca(&loaded_leaf_pem, ca_pem)? {
            leaf_issuer_fingerprint = Some(fp.clone());
            break;
        }
    }
    let (trusts_new_ca, using_new_leaf) = match state.and_then(|s| s.new_ca.as_ref()) {
        Some(new_ca) => (
            loaded_bundle_fingerprints.contains(&new_ca.fingerprint_sha256),
            leaf_issuer_fingerprint.as_deref() == Some(new_ca.fingerprint_sha256.as_str()),
        ),
        None => (true, leaf_issuer_fingerprint.is_some()),
    };
    Ok(NodeCaStatus {
        node_id: node_id.to_string(),
        component: component.to_string(),
        trusts_new_ca,
        using_new_leaf,
        leaf_issuer_fingerprint,
        bundle_fingerprints: loaded_bundle_fingerprints,
        reported_at_unix: now_unix(),
    })
}

/// Inspects on-disk bundle, local leaf certs, and reported node statuses to determine
/// whether phase 2 (`complete`) is safe to run.
pub fn inspect_ca_rotation_status(
    ca_dir: &Path,
    state: &CaRotationState,
) -> Result<CaRotationStatusReport, SecurityError> {
    let ca_crt_path = ca_dir.join("ca.crt");
    let on_disk_bundle_fingerprints = if ca_crt_path.is_file() {
        let pem = fs::read_to_string(&ca_crt_path)?;
        parse_ca_bundle_pem(&pem)?
            .into_iter()
            .map(|(s, _)| s.fingerprint_sha256)
            .collect()
    } else {
        Vec::new()
    };

    let new_ca_pem = load_ca_pem_by_role(ca_dir, "ca-new.crt", state.new_ca.as_ref())?;
    let old_ca_pem = load_ca_pem_by_role(ca_dir, "ca-old.crt", state.old_ca.as_ref())?;

    let mut local_leafs = Vec::new();
    let mut blocking_reasons = Vec::new();

    if ca_dir.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(ca_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                name.ends_with(".crt") && !name.starts_with("ca")
            })
            .collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let file = entry.file_name().to_string_lossy().to_string();
            let leaf_pem = fs::read_to_string(entry.path())?;
            let signed_by_new = match new_ca_pem.as_deref() {
                Some(ca) => verify_leaf_signed_by_ca(&leaf_pem, ca)?,
                None => false,
            };
            let signed_by_old = match old_ca_pem.as_deref() {
                Some(ca) => verify_leaf_signed_by_ca(&leaf_pem, ca)?,
                None => false,
            };
            if state.phase == CaRotationPhase::Prepared && !signed_by_new {
                blocking_reasons.push(format!(
                    "local leaf certificate {file} is not signed by the new CA"
                ));
            }
            local_leafs.push(LocalLeafStatus {
                file,
                signed_by_new_ca: signed_by_new,
                signed_by_old_ca: signed_by_old,
            });
        }
    }

    if state.phase == CaRotationPhase::Prepared {
        for (key, node) in &state.nodes {
            if !node.trusts_new_ca {
                blocking_reasons.push(format!(
                    "node/component {key} has not yet loaded the new CA into its trust bundle"
                ));
            }
            if !node.using_new_leaf {
                blocking_reasons.push(format!(
                    "node/component {key} is still presenting an old-CA leaf certificate"
                ));
            }
        }
    }

    let ready_to_complete = state.phase == CaRotationPhase::Prepared && blocking_reasons.is_empty();

    Ok(CaRotationStatusReport {
        state: state.clone(),
        on_disk_bundle_fingerprints,
        local_leafs,
        ready_to_complete,
        blocking_reasons,
    })
}

/// Phase 2: removes the retired CA from `ca.crt` once all reported nodes and local leafs
/// use the new CA (or immediately when `force` is true), and removes `ca-old.key` / `ca-old.crt`.
pub fn complete_ca_rotation(
    ca_dir: &Path,
    state: &CaRotationState,
    force: bool,
) -> Result<CaRotationState, SecurityError> {
    if state.phase != CaRotationPhase::Prepared {
        return Err(SecurityError::CaRotation(format!(
            "cannot complete CA rotation from phase '{}' (expected 'prepared')",
            state.phase
        )));
    }

    let report = inspect_ca_rotation_status(ca_dir, state)?;
    if !report.ready_to_complete && !force {
        return Err(SecurityError::CaRotation(format!(
            "refusing to complete CA rotation while peers or certificates still depend on the old CA (pass --force to override): {}",
            report.blocking_reasons.join("; ")
        )));
    }

    let old_fp = state
        .old_ca
        .as_ref()
        .map(|c| c.fingerprint_sha256.as_str())
        .ok_or_else(|| {
            SecurityError::CaRotation("missing old CA fingerprint in rotation state".to_string())
        })?;

    let ca_crt_path = ca_dir.join("ca.crt");
    let current_bundle = fs::read_to_string(&ca_crt_path)?;
    let pruned_bundle = remove_ca_from_bundle(&current_bundle, old_fp)?;
    atomic_write_file(&ca_crt_path, pruned_bundle.as_bytes(), false)?;

    let _ = fs::remove_file(ca_dir.join("ca-old.key"));
    let _ = fs::remove_file(ca_dir.join("ca-old.crt"));
    let _ = fs::remove_file(ca_dir.join("ca-new.key"));
    let _ = fs::remove_file(ca_dir.join("ca-new.crt"));

    let active_bundle_fingerprints = parse_ca_bundle_pem(&pruned_bundle)?
        .into_iter()
        .map(|(s, _)| s.fingerprint_sha256)
        .collect();

    let mut completed = state.clone();
    completed.phase = CaRotationPhase::Completed;
    completed.completed_at_unix = Some(now_unix());
    completed.active_bundle_fingerprints = active_bundle_fingerprints;
    save_local_rotation_state(ca_dir, &completed)?;
    Ok(completed)
}

fn load_ca_pem_by_role(
    ca_dir: &Path,
    dedicated_file: &str,
    summary: Option<&CaCertSummary>,
) -> Result<Option<String>, SecurityError> {
    let p = ca_dir.join(dedicated_file);
    if p.is_file() {
        return Ok(Some(fs::read_to_string(p)?));
    }
    let Some(target) = summary else {
        return Ok(None);
    };
    let bundle_path = ca_dir.join("ca.crt");
    if !bundle_path.is_file() {
        return Ok(None);
    }
    let pem = fs::read_to_string(bundle_path)?;
    for (s, block) in parse_ca_bundle_pem(&pem)? {
        if s.fingerprint_sha256 == target.fingerprint_sha256 {
            return Ok(Some(block));
        }
    }
    Ok(None)
}

fn reissue_pki_leafs(
    ca_dir: &Path,
    new_ca_key: &KeyPair,
    extra_server_ips: &[IpAddr],
) -> Result<(), SecurityError> {
    let mut names: Vec<String> = fs::read_dir(ca_dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|name| name.ends_with(".crt") && !name.starts_with("ca"))
        .collect();
    names.sort();

    // Parse every existing certificate before changing any file, so an unsupported
    // certificate cannot leave the directory only partially reissued.
    let mut pending = Vec::new();
    for name in names {
        let pem = fs::read_to_string(ca_dir.join(&name))?;
        let mut params = leaf_params_from_pem(&pem)
            .map_err(|e| SecurityError::CaRotation(format!("cannot reissue {name}: {e}")))?;
        for &ip in extra_server_ips {
            let san = SanType::IpAddress(ip);
            if !ip.is_unspecified()
                && (name == "server.crt"
                    || params
                        .extended_key_usages
                        .contains(&ExtendedKeyUsagePurpose::ServerAuth))
                && !params.subject_alt_names.contains(&san)
            {
                params.subject_alt_names.push(san);
            }
        }
        if name == "server.crt" {
            // The server certificate also authenticates outbound Raft peer connections.
            if !params.extended_key_usages.is_empty()
                && !params
                    .extended_key_usages
                    .contains(&ExtendedKeyUsagePurpose::ClientAuth)
            {
                params
                    .extended_key_usages
                    .push(ExtendedKeyUsagePurpose::ClientAuth);
            }
            if !params.key_usages.is_empty()
                && !params
                    .key_usages
                    .contains(&KeyUsagePurpose::DigitalSignature)
            {
                params.key_usages.push(KeyUsagePurpose::DigitalSignature);
            }
        }
        pending.push((name, params));
    }

    let ca_params = build_ca_params();
    let issuer = Issuer::from_params(&ca_params, new_ca_key);
    let mut issued = Vec::new();
    for (name, params) in pending {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let cert = params.signed_by(&key, &issuer)?;
        issued.push((name, cert.pem(), key.serialize_pem()));
    }
    for (name, cert, key) in issued {
        let stem = name.trim_end_matches(".crt");
        atomic_write_file(&ca_dir.join(&name), cert.as_bytes(), false)?;
        atomic_write_file(&ca_dir.join(format!("{stem}.key")), key.as_bytes(), true)?;
    }
    Ok(())
}

fn der_error(msg: &str) -> SecurityError {
    SecurityError::CaRotation(format!("invalid certificate encoding: {msg}"))
}

/// Reads one DER element and returns its tag and content, advancing the input.
fn der_next<'a>(input: &mut &'a [u8]) -> Result<(u8, &'a [u8]), SecurityError> {
    let data = *input;
    if data.len() < 2 {
        return Err(der_error("truncated element"));
    }
    let tag = data[0];
    let mut pos = 2usize;
    let mut len = data[1] as usize;
    if len & 0x80 != 0 {
        let count = len & 0x7f;
        if count == 0 || count > 4 || data.len() < 2 + count {
            return Err(der_error("invalid length"));
        }
        len = 0;
        for byte in &data[2..2 + count] {
            len = (len << 8) | *byte as usize;
        }
        pos += count;
    }
    if data.len() - pos < len {
        return Err(der_error("truncated content"));
    }
    *input = &data[pos + len..];
    Ok((tag, &data[pos..pos + len]))
}

fn der_expect<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8], SecurityError> {
    let (actual, value) = der_next(input)?;
    if actual != tag {
        return Err(der_error("unexpected element"));
    }
    Ok(value)
}

fn decode_oid(bytes: &[u8]) -> Result<Vec<u64>, SecurityError> {
    if bytes.is_empty() {
        return Err(der_error("empty object identifier"));
    }
    let mut arcs = Vec::new();
    let mut value = 0u64;
    for &byte in bytes {
        if value > (u64::MAX >> 7) {
            return Err(der_error("object identifier too large"));
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (value / 40).min(2);
                arcs.push(first);
                arcs.push(value - first * 40);
            } else {
                arcs.push(value);
            }
            value = 0;
        }
    }
    if bytes[bytes.len() - 1] & 0x80 != 0 {
        return Err(der_error("unterminated object identifier"));
    }
    Ok(arcs)
}

fn der_text(tag: u8, value: &[u8]) -> Result<String, SecurityError> {
    match tag {
        0x0c | 0x12 | 0x13 | 0x14 | 0x16 => std::str::from_utf8(value)
            .map(str::to_string)
            .map_err(|_| der_error("name is not valid text")),
        0x1e => {
            if !value.len().is_multiple_of(2) {
                return Err(der_error("invalid BMP string"));
            }
            let units: Vec<u16> = value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16(&units).map_err(|_| der_error("invalid BMP string"))
        }
        _ => Err(der_error("unsupported subject attribute encoding")),
    }
}

/// Builds certificate parameters that preserve the identity, subject alternative names and
/// permitted usages of an existing leaf certificate.
fn leaf_params_from_pem(pem: &str) -> Result<CertificateParams, SecurityError> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| SecurityError::Pem(e.to_string()))?;
    let mut outer = der.as_ref();
    let mut cert = der_expect(&mut outer, 0x30)?;
    let mut tbs = der_expect(&mut cert, 0x30)?;
    if tbs.first() == Some(&0xa0) {
        der_next(&mut tbs)?;
    }
    // serial number, signature algorithm, issuer, validity
    for _ in 0..4 {
        der_next(&mut tbs)?;
    }
    let mut subject = der_expect(&mut tbs, 0x30)?;
    der_expect(&mut tbs, 0x30)?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    while !subject.is_empty() {
        let mut set = der_expect(&mut subject, 0x31)?;
        while !set.is_empty() {
            let mut attr = der_expect(&mut set, 0x30)?;
            let oid = decode_oid(der_expect(&mut attr, 0x06)?)?;
            let (tag, value) = der_next(&mut attr)?;
            let kind = match oid.as_slice() {
                [2, 5, 4, 6] => DnType::CountryName,
                [2, 5, 4, 7] => DnType::LocalityName,
                [2, 5, 4, 8] => DnType::StateOrProvinceName,
                [2, 5, 4, 10] => DnType::OrganizationName,
                [2, 5, 4, 11] => DnType::OrganizationalUnitName,
                [2, 5, 4, 3] => DnType::CommonName,
                _ => DnType::CustomDnType(oid),
            };
            if dn.get(&kind).is_some() {
                return Err(der_error("duplicate subject attribute cannot be preserved"));
            }
            dn.push(kind, der_text(tag, value)?);
        }
    }
    params.distinguished_name = dn;

    while !tbs.is_empty() {
        let (tag, mut content) = der_next(&mut tbs)?;
        if tag != 0xa3 {
            continue;
        }
        let mut extensions = der_expect(&mut content, 0x30)?;
        while !extensions.is_empty() {
            let mut ext = der_expect(&mut extensions, 0x30)?;
            let oid = decode_oid(der_expect(&mut ext, 0x06)?)?;
            let (mut tag, mut value) = der_next(&mut ext)?;
            if tag == 0x01 {
                (tag, value) = der_next(&mut ext)?;
            }
            if tag != 0x04 {
                return Err(der_error("invalid extension"));
            }
            let mut inner = value;
            match oid.as_slice() {
                [2, 5, 29, 15] => {
                    let bits = der_expect(&mut inner, 0x03)?;
                    let usages = [
                        KeyUsagePurpose::DigitalSignature,
                        KeyUsagePurpose::ContentCommitment,
                        KeyUsagePurpose::KeyEncipherment,
                        KeyUsagePurpose::DataEncipherment,
                        KeyUsagePurpose::KeyAgreement,
                        KeyUsagePurpose::KeyCertSign,
                        KeyUsagePurpose::CrlSign,
                        KeyUsagePurpose::EncipherOnly,
                        KeyUsagePurpose::DecipherOnly,
                    ];
                    for (i, usage) in usages.iter().enumerate() {
                        if bits
                            .get(1 + i / 8)
                            .is_some_and(|byte| byte & (0x80 >> (i % 8)) != 0)
                        {
                            params.key_usages.push(*usage);
                        }
                    }
                }
                [2, 5, 29, 17] => {
                    let mut names = der_expect(&mut inner, 0x30)?;
                    while !names.is_empty() {
                        let (tag, name) = der_next(&mut names)?;
                        let san = match tag {
                            0x81 => SanType::Rfc822Name(der_text(0x16, name)?.try_into()?),
                            0x82 => SanType::DnsName(der_text(0x16, name)?.try_into()?),
                            0x86 => SanType::URI(der_text(0x16, name)?.try_into()?),
                            0x87 => {
                                let ip = match name.len() {
                                    4 => {
                                        let mut octets = [0u8; 4];
                                        octets.copy_from_slice(name);
                                        IpAddr::V4(Ipv4Addr::from(octets))
                                    }
                                    16 => {
                                        let mut octets = [0u8; 16];
                                        octets.copy_from_slice(name);
                                        IpAddr::V6(Ipv6Addr::from(octets))
                                    }
                                    _ => {
                                        return Err(der_error(
                                            "invalid IP subject alternative name",
                                        ));
                                    }
                                };
                                SanType::IpAddress(ip)
                            }
                            _ => {
                                return Err(der_error("unsupported subject alternative name type"));
                            }
                        };
                        params.subject_alt_names.push(san);
                    }
                }
                [2, 5, 29, 37] => {
                    let mut purposes = der_expect(&mut inner, 0x30)?;
                    while !purposes.is_empty() {
                        let purpose = decode_oid(der_expect(&mut purposes, 0x06)?)?;
                        params.extended_key_usages.push(match purpose.as_slice() {
                            [2, 5, 29, 37, 0] => ExtendedKeyUsagePurpose::Any,
                            [1, 3, 6, 1, 5, 5, 7, 3, 1] => ExtendedKeyUsagePurpose::ServerAuth,
                            [1, 3, 6, 1, 5, 5, 7, 3, 2] => ExtendedKeyUsagePurpose::ClientAuth,
                            [1, 3, 6, 1, 5, 5, 7, 3, 3] => ExtendedKeyUsagePurpose::CodeSigning,
                            [1, 3, 6, 1, 5, 5, 7, 3, 4] => ExtendedKeyUsagePurpose::EmailProtection,
                            [1, 3, 6, 1, 5, 5, 7, 3, 8] => ExtendedKeyUsagePurpose::TimeStamping,
                            [1, 3, 6, 1, 5, 5, 7, 3, 9] => ExtendedKeyUsagePurpose::OcspSigning,
                            _ => ExtendedKeyUsagePurpose::Other(purpose),
                        });
                    }
                }
                _ => {}
            }
        }
    }
    Ok(params)
}

fn encode_cert_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn atomic_write_file(path: &Path, data: &[u8], secret: bool) -> Result<(), SecurityError> {
    let tmp = path.with_extension(format!("tmp.ca-rot.{}", std::process::id()));
    #[cfg(unix)]
    if secret {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(data)?;
    } else {
        fs::write(&tmp, data)?;
    }
    #[cfg(not(unix))]
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = secret;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::{generate_root_ca_pem, init_cluster_certs};
    use crate::rotation::{ReloadableClientCertVerifier, ReloadableServerCertVerifier};
    use tempfile::TempDir;

    #[test]
    fn bundle_combine_deduplicates_and_remove_prunes_old_ca() {
        let ca1 = generate_root_ca_pem().unwrap();
        let ca2 = generate_root_ca_pem().unwrap();

        let p1 = parse_ca_bundle_pem(&ca1).unwrap();
        let p2 = parse_ca_bundle_pem(&ca2).unwrap();
        assert_eq!(p1.len(), 1);
        assert_eq!(p2.len(), 1);
        assert_ne!(p1[0].0.fingerprint_sha256, p2[0].0.fingerprint_sha256);

        let combined = combine_ca_bundles(&ca2, &ca1).unwrap();
        let parsed = parse_ca_bundle_pem(&combined).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0.fingerprint_sha256, p2[0].0.fingerprint_sha256);
        assert_eq!(parsed[1].0.fingerprint_sha256, p1[0].0.fingerprint_sha256);

        let dedup = combine_ca_bundles(&combined, &ca1).unwrap();
        assert_eq!(parse_ca_bundle_pem(&dedup).unwrap().len(), 2);

        let pruned = remove_ca_from_bundle(&combined, &p1[0].0.fingerprint_sha256).unwrap();
        let pruned_parsed = parse_ca_bundle_pem(&pruned).unwrap();
        assert_eq!(pruned_parsed.len(), 1);
        assert_eq!(
            pruned_parsed[0].0.fingerprint_sha256,
            p2[0].0.fingerprint_sha256
        );

        let err = remove_ca_from_bundle(&pruned, &p2[0].0.fingerprint_sha256).unwrap_err();
        assert!(err.to_string().contains("last remaining CA"));
    }

    #[test]
    fn two_phase_state_machine_enforces_readiness_and_force_override() {
        let dir = TempDir::new().unwrap();
        init_cluster_certs(dir.path()).unwrap();

        let old_ca_pem = fs::read_to_string(dir.path().join("ca.crt")).unwrap();
        let old_admin_pem = fs::read_to_string(dir.path().join("admin.crt")).unwrap();
        assert!(verify_leaf_signed_by_ca(&old_admin_pem, &old_ca_pem).unwrap());

        let mut st = start_ca_rotation(dir.path(), "cluster", None, &[]).unwrap();
        assert_eq!(st.phase, CaRotationPhase::Prepared);
        assert_eq!(st.generation, 1);
        assert_eq!(st.active_bundle_fingerprints.len(), 2);

        assert!(start_ca_rotation(dir.path(), "cluster", Some(&st), &[]).is_err());

        let new_ca_pem = fs::read_to_string(dir.path().join("ca-new.crt")).unwrap();
        let new_admin_pem = fs::read_to_string(dir.path().join("admin.crt")).unwrap();
        let new_server_pem = fs::read_to_string(dir.path().join("server.crt")).unwrap();
        assert!(verify_leaf_signed_by_ca(&new_admin_pem, &new_ca_pem).unwrap());
        assert!(!verify_leaf_signed_by_ca(&new_admin_pem, &old_ca_pem).unwrap());
        assert!(verify_leaf_signed_by_ca(&new_server_pem, &new_ca_pem).unwrap());
        assert!(!verify_leaf_signed_by_ca(&new_server_pem, &old_ca_pem).unwrap());

        st.merge_node_statuses([NodeCaStatus {
            node_id: "node-2".to_string(),
            component: "apiserver".to_string(),
            trusts_new_ca: true,
            using_new_leaf: false,
            leaf_issuer_fingerprint: st.old_ca.as_ref().map(|c| c.fingerprint_sha256.clone()),
            bundle_fingerprints: st.active_bundle_fingerprints.clone(),
            reported_at_unix: now_unix(),
        }]);
        let report = inspect_ca_rotation_status(dir.path(), &st).unwrap();
        assert!(!report.ready_to_complete);
        assert!(!report.blocking_reasons.is_empty());
        assert!(complete_ca_rotation(dir.path(), &st, false).is_err());

        st.merge_node_statuses([NodeCaStatus {
            node_id: "node-2".to_string(),
            component: "apiserver".to_string(),
            trusts_new_ca: true,
            using_new_leaf: true,
            leaf_issuer_fingerprint: st.new_ca.as_ref().map(|c| c.fingerprint_sha256.clone()),
            bundle_fingerprints: st.active_bundle_fingerprints.clone(),
            reported_at_unix: now_unix(),
        }]);
        let done = complete_ca_rotation(dir.path(), &st, false).unwrap();
        assert_eq!(done.phase, CaRotationPhase::Completed);
        assert_eq!(done.active_bundle_fingerprints.len(), 1);
        assert!(!dir.path().join("ca-old.key").exists());

        let final_ca_pem = fs::read_to_string(dir.path().join("ca.crt")).unwrap();
        assert!(verify_leaf_signed_by_ca(&new_admin_pem, &final_ca_pem).unwrap());
        assert!(!verify_leaf_signed_by_ca(&old_admin_pem, &final_ca_pem).unwrap());

        assert!(complete_ca_rotation(dir.path(), &done, false).is_err());
    }

    #[test]
    fn complete_with_force_overrides_lagging_node() {
        let dir = TempDir::new().unwrap();
        init_cluster_certs(dir.path()).unwrap();
        let mut st = start_ca_rotation(dir.path(), "cluster", None, &[]).unwrap();
        st.merge_node_statuses([NodeCaStatus {
            node_id: "node-lagging".to_string(),
            component: "agent".to_string(),
            trusts_new_ca: false,
            using_new_leaf: false,
            leaf_issuer_fingerprint: None,
            bundle_fingerprints: vec![],
            reported_at_unix: now_unix(),
        }]);
        assert!(complete_ca_rotation(dir.path(), &st, false).is_err());
        let done = complete_ca_rotation(dir.path(), &st, true).unwrap();
        assert_eq!(done.phase, CaRotationPhase::Completed);
    }

    #[test]
    fn reloadable_verifiers_hot_reload_dual_and_pruned_bundles() {
        let dir = TempDir::new().unwrap();
        init_cluster_certs(dir.path()).unwrap();

        let ca_path = dir.path().join("ca.crt");
        let client_v = ReloadableClientCertVerifier::from_file(&ca_path, false).unwrap();
        let server_v = ReloadableServerCertVerifier::from_file(&ca_path).unwrap();
        assert_eq!(client_v.generation(), 1);
        assert_eq!(client_v.bundle_fingerprints().len(), 1);
        assert_eq!(server_v.generation(), 1);
        assert_eq!(server_v.bundle_fingerprints().len(), 1);

        let st = start_ca_rotation(dir.path(), "cluster", None, &[]).unwrap();
        assert!(client_v.reload_now().unwrap());
        assert!(server_v.reload_now().unwrap());
        assert_eq!(client_v.generation(), 2);
        assert_eq!(client_v.bundle_fingerprints().len(), 2);
        assert_eq!(server_v.generation(), 2);
        assert_eq!(server_v.bundle_fingerprints().len(), 2);

        let _ = complete_ca_rotation(dir.path(), &st, false).unwrap();
        assert!(client_v.reload_now().unwrap());
        assert!(server_v.reload_now().unwrap());
        assert_eq!(client_v.generation(), 3);
        assert_eq!(client_v.bundle_fingerprints().len(), 1);
        assert_eq!(server_v.generation(), 3);
        assert_eq!(server_v.bundle_fingerprints().len(), 1);
    }
    #[test]
    fn reissued_leafs_preserve_identity_roles_names_and_usages() {
        let dir = TempDir::new().unwrap();
        init_cluster_certs(dir.path()).unwrap();
        crate::certs::issue_client_cert(dir.path(), "alice", Some("editor"), dir.path()).unwrap();

        let old_key =
            KeyPair::from_pem(&fs::read_to_string(dir.path().join("ca.key")).unwrap()).unwrap();
        let old_ca = build_ca_params();
        let mut custom = CertificateParams::default();
        custom.distinguished_name = DistinguishedName::new();
        custom
            .distinguished_name
            .push(DnType::CommonName, "custom-server");
        custom.subject_alt_names = vec![
            SanType::DnsName("api.example.test".try_into().unwrap()),
            SanType::IpAddress("192.0.2.10".parse().unwrap()),
            SanType::IpAddress("2001:db8::10".parse().unwrap()),
        ];
        custom.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        custom.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = custom
            .signed_by(&leaf_key, &Issuer::from_params(&old_ca, &old_key))
            .unwrap();
        fs::write(dir.path().join("server.crt"), cert.pem()).unwrap();
        fs::write(dir.path().join("server.key"), leaf_key.serialize_pem()).unwrap();

        let alice_before =
            leaf_params_from_pem(&fs::read_to_string(dir.path().join("alice.crt")).unwrap())
                .unwrap();
        let extra: IpAddr = "198.51.100.7".parse().unwrap();
        let state = start_ca_rotation(dir.path(), "cluster", None, &[extra]).unwrap();

        let server =
            leaf_params_from_pem(&fs::read_to_string(dir.path().join("server.crt")).unwrap())
                .unwrap();
        assert_eq!(server.distinguished_name, custom.distinguished_name);
        let mut expected = custom.subject_alt_names.clone();
        expected.push(SanType::IpAddress(extra));
        assert_eq!(server.subject_alt_names, expected);
        assert!(
            server
                .extended_key_usages
                .contains(&ExtendedKeyUsagePurpose::ServerAuth)
        );
        assert!(
            server
                .extended_key_usages
                .contains(&ExtendedKeyUsagePurpose::ClientAuth)
        );

        let alice_pem = fs::read_to_string(dir.path().join("alice.crt")).unwrap();
        let alice_after = leaf_params_from_pem(&alice_pem).unwrap();
        assert_eq!(
            alice_after.distinguished_name,
            alice_before.distinguished_name
        );
        assert_eq!(
            alice_after
                .distinguished_name
                .get(&DnType::OrganizationalUnitName),
            Some(&rcgen::DnValue::Utf8String("editor".to_string()))
        );
        assert_eq!(
            alice_after.extended_key_usages,
            vec![ExtendedKeyUsagePurpose::ClientAuth]
        );
        let new_ca = fs::read_to_string(dir.path().join("ca-new.crt")).unwrap();
        assert!(verify_leaf_signed_by_ca(&alice_pem, &new_ca).unwrap());
        assert_eq!(state.phase, CaRotationPhase::Prepared);
    }
}
