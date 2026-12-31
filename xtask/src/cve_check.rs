//! `cargo xtask upstream-cve-check` and `cargo xtask k8s-cve-check`.
//!
//! Validates machine-readable CVE coverage files under `security/cve-coverage/`:
//! - Offline mode (`--offline`, required on PRs): verifies schema, status values,
//!   non-empty reasons, and that every `test` named on a `protected` or `fixed`
//!   entry exists as a Rust test function (`fn <test_name>`) under `crates/`.
//! - Online mode (default, scheduled daily in CI): runs all offline checks and
//!   fetches live upstream feeds (official Kubernetes CVE JSON feed and OSV.dev
//!   package queries) to fail if any upstream CVE/advisory ID is missing from
//!   `security/cve-coverage/<upstream>.json`.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const REGISTRY_PATH: &str = "security/cve-coverage/upstreams.json";

pub fn run(root: &Path, args: &[String]) -> bool {
    let mut offline = false;
    let mut only_upstream: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--offline" => offline = true,
            "--upstream" => {
                let Some(name) = args.get(i + 1) else {
                    eprintln!("upstream-cve-check: --upstream requires a name");
                    return false;
                };
                only_upstream = Some(name.clone());
                i += 1;
            }
            other => {
                eprintln!(
                    "upstream-cve-check: unknown option `{other}` (expected --offline or --upstream <name>)"
                );
                return false;
            }
        }
        i += 1;
    }

    let reg_path = root.join(REGISTRY_PATH);
    let Ok(reg_raw) = fs::read_to_string(&reg_path) else {
        eprintln!("upstream-cve-check: cannot read {}", reg_path.display());
        return false;
    };
    let Ok(reg_json) = serde_json::from_str::<Value>(&reg_raw) else {
        eprintln!("upstream-cve-check: invalid JSON in {}", reg_path.display());
        return false;
    };
    let Some(upstreams) = reg_json.get("upstreams").and_then(Value::as_array) else {
        eprintln!("upstream-cve-check: missing `upstreams` array in {REGISTRY_PATH}");
        return false;
    };

    // Index all Rust function names under crates/ once for fast offline verification.
    let rust_fns = collect_rust_fn_names(&root.join("crates"));

    let mut problems: Vec<String> = Vec::new();
    let mut checked_upstreams = 0usize;
    let mut total_entries = 0usize;

    for u in upstreams {
        let Some(name) = u.get("name").and_then(Value::as_str) else {
            problems.push("registry entry missing `name`".into());
            continue;
        };
        if let Some(ref filter) = only_upstream
            && name != filter
        {
            continue;
        }
        checked_upstreams += 1;
        let Some(cov_rel) = u.get("coverage_file").and_then(Value::as_str) else {
            problems.push(format!("{name}: missing `coverage_file`"));
            continue;
        };
        let cov_path = root.join(cov_rel);
        let Ok(cov_raw) = fs::read_to_string(&cov_path) else {
            problems.push(format!("{name}: cannot read {}", cov_path.display()));
            continue;
        };
        let Ok(cov_json) = serde_json::from_str::<Value>(&cov_raw) else {
            problems.push(format!("{name}: invalid JSON in {cov_rel}"));
            continue;
        };
        let Some(entries) = cov_json.get("entries").and_then(Value::as_array) else {
            problems.push(format!("{name}: missing `entries` array in {cov_rel}"));
            continue;
        };

        let mut covered_ids: BTreeSet<String> = BTreeSet::new();
        let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();

        for (idx, entry) in entries.iter().enumerate() {
            let Some(id) = entry
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                problems.push(format!("{name}: entries[{idx}] missing non-empty `id`"));
                continue;
            };
            if !covered_ids.insert(id.to_string()) {
                problems.push(format!("{name}: duplicate entry id `{id}` in {cov_rel}"));
            }
            if let Some(cve) = entry.get("cve").and_then(Value::as_str) {
                covered_ids.insert(cve.to_string());
            }
            let status = entry.get("status").and_then(Value::as_str).unwrap_or("");
            if !matches!(status, "not-applicable" | "protected" | "fixed") {
                problems.push(format!(
                    "{name}: {id} has invalid status `{status}` (expected not-applicable, protected, or fixed)"
                ));
            } else {
                *status_counts.entry(status.to_string()).or_insert(0) += 1;
            }
            let reason = entry
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if reason.is_empty() {
                problems.push(format!("{name}: {id} missing non-empty `reason`"));
            }
            if name != "kubernetes" {
                let assessment = entry
                    .get("assessment")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if assessment.is_empty() {
                    problems.push(format!(
                        "{name}: {id} missing recorded per-advisory `assessment`"
                    ));
                } else if !assessment.contains(id) {
                    problems.push(format!(
                        "{name}: {id} assessment must name this advisory id"
                    ));
                } else if assessment.contains("without sharing Go code") {
                    problems.push(format!(
                        "{name}: {id} assessment is the generic reimplementation note, not a per-advisory review"
                    ));
                }
            }
            let test_name = entry
                .get("test")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if name == "kubernetes" && status == "protected" {
                let slug = id.to_ascii_lowercase().replace('-', "_");
                match test_name {
                    Some(tn) if tn.contains(&slug) => {}
                    Some(tn) => problems.push(format!(
                        "{name}: {id} is protected but test `{tn}` is not named after the CVE"
                    )),
                    None => {}
                }
            }
            if matches!(status, "protected" | "fixed") {
                match test_name {
                    None => {
                        problems.push(format!(
                            "{name}: {id} has status `{status}` but no `test` name"
                        ));
                    }
                    Some(tn) if !rust_fns.contains(tn) => {
                        problems.push(format!(
                            "{name}: {id} references test `{tn}`, which was not found in crates/"
                        ));
                    }
                    Some(_) => {}
                }
            } else if let Some(tn) = test_name
                && !rust_fns.contains(tn)
            {
                problems.push(format!(
                    "{name}: {id} references test `{tn}`, which was not found in crates/"
                ));
            }
        }

        total_entries += entries.len();

        if !offline {
            let kind = u.get("kind").and_then(Value::as_str).unwrap_or("");
            match kind {
                "k8s-official-feed" => {
                    let url = u.get("url").and_then(Value::as_str).unwrap_or("");
                    match fetch_k8s_feed_ids(url) {
                        Ok(feed_ids) => {
                            for fid in &feed_ids {
                                if !covered_ids.contains(fid) {
                                    problems.push(format!(
                                        "{name}: official feed ID `{fid}` is missing from {cov_rel}"
                                    ));
                                }
                            }
                            println!(
                                "upstream-cve-check: {name} online OK (feed={}, covered={})",
                                feed_ids.len(),
                                entries.len()
                            );
                        }
                        Err(e) => problems.push(format!("{name}: failed to fetch K8s feed: {e}")),
                    }
                }
                "osv-package" => {
                    let eco = u.get("ecosystem").and_then(Value::as_str).unwrap_or("");
                    let pkg = u.get("package").and_then(Value::as_str).unwrap_or("");
                    match fetch_osv_ids(eco, pkg) {
                        Ok(osv_ids) => {
                            for oid in &osv_ids {
                                if !covered_ids.contains(oid) {
                                    problems.push(format!(
                                        "{name}: OSV advisory `{oid}` ({eco}:{pkg}) is missing from {cov_rel}"
                                    ));
                                }
                            }
                            println!(
                                "upstream-cve-check: {name} online OK (osv={}, covered={})",
                                osv_ids.len(),
                                entries.len()
                            );
                        }
                        Err(e) => problems.push(format!("{name}: failed to query OSV.dev: {e}")),
                    }
                }
                "linux-subsystems" => {
                    println!(
                        "upstream-cve-check: {name} subsystem baseline OK (covered={})",
                        entries.len()
                    );
                }
                other => {
                    problems.push(format!("{name}: unsupported upstream kind `{other}`"));
                }
            }
        } else {
            let fixed = status_counts.get("fixed").copied().unwrap_or(0);
            let prot = status_counts.get("protected").copied().unwrap_or(0);
            let na = status_counts.get("not-applicable").copied().unwrap_or(0);
            println!(
                "upstream-cve-check: {name} offline OK (total={}, fixed={fixed}, protected={prot}, not-applicable={na})",
                entries.len()
            );
        }
    }

    if checked_upstreams == 0 {
        problems.push(format!(
            "no upstream matched filter {:?}",
            only_upstream.as_deref()
        ));
    }

    for p in &problems {
        eprintln!("upstream-cve-check: ERROR: {p}");
    }
    println!(
        "upstream-cve-check: checked {checked_upstreams} upstream(s), {total_entries} entry(ies), {} problem(s) [mode={}]",
        problems.len(),
        if offline { "offline" } else { "online" }
    );
    problems.is_empty()
}

fn collect_rust_fn_names(dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().and_then(|s| s.to_str()) == Some("target") {
                    continue;
                }
                stack.push(path);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs")
                && let Ok(content) = fs::read_to_string(&path)
            {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed
                        .strip_prefix("fn ")
                        .or_else(|| trimmed.strip_prefix("async fn "))
                        .or_else(|| trimmed.strip_prefix("pub fn "))
                        .or_else(|| trimmed.strip_prefix("pub async fn "))
                        .or_else(|| trimmed.strip_prefix("pub(crate) fn "))
                        .or_else(|| trimmed.strip_prefix("pub(crate) async fn "))
                    {
                        let name: String = rest
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if !name.is_empty() {
                            out.insert(name);
                        }
                    }
                }
            }
        }
    }
    out
}

fn fetch_k8s_feed_ids(url: &str) -> Result<Vec<String>, String> {
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "30", url])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let val: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid feed JSON: {e}"))?;
    let items = val
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "feed JSON missing `items` array".to_string())?;
    Ok(items
        .iter()
        .filter_map(|it| {
            it.get("id")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .collect())
}

fn fetch_osv_ids(ecosystem: &str, package: &str) -> Result<Vec<String>, String> {
    let payload = serde_json::json!({
        "package": {
            "name": package,
            "ecosystem": ecosystem,
        }
    })
    .to_string();
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "30",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &payload,
            "https://api.osv.dev/v1/query",
        ])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let val: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid OSV JSON: {e}"))?;
    let Some(vulns) = val.get("vulns").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    Ok(vulns
        .iter()
        .filter_map(|v| v.get("id").and_then(Value::as_str).map(ToString::to_string))
        .collect())
}
