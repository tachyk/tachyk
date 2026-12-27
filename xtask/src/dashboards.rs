//! Grafana dashboard validation (`cargo xtask dashboards-check`).
//!
//! Verifies that every `dashboards/*.json` file:
//! - is valid JSON with the top-level fields Grafana expects (`title`, `uid`,
//!   `schemaVersion`, `panels`, `templating`),
//! - has unique dashboard `uid`s and unique panel `id`s within a dashboard,
//! - gives every panel a `type`, a `title`, and a `gridPos`, and every query
//!   target a non-empty `expr`,
//! - references only `tachyk_*` metric names that the Rust sources under
//!   `crates/` actually declare in a Prometheus `# HELP` or `# TYPE` line or
//!   emit as a sample. Metric names built with a format placeholder, such as
//!   `tachyk_node_pressure_{res}_some_avg10`, match any single label-safe
//!   segment in place of the placeholder.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Metric names declared by the codebase.
#[derive(Debug, Default)]
pub struct MetricCatalog {
    exact: BTreeSet<String>,
    /// Patterns split at `{...}` placeholders.
    patterns: Vec<Vec<String>>,
}

fn is_metric_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Extracts `tachyk_*` metric names (optionally containing `{placeholder}`
/// segments) from `text`. A name only counts when it is immediately followed
/// by a label set, a range selector, an operator, whitespace, or the end of
/// the text. Crate paths such as `tachyk_store::Store` are ignored.
fn metric_tokens(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(pos) = text[i..].find("tachyk_") {
        let start = i + pos;
        if start > 0 && is_metric_char(bytes[start - 1] as char) {
            i = start + "tachyk_".len();
            continue;
        }
        let mut end = start + "tachyk_".len();
        loop {
            if end < bytes.len() && is_metric_char(bytes[end] as char) {
                end += 1;
            } else if end < bytes.len()
                && bytes[end] == b'{'
                && let Some(close) = text[end..].find('}')
                && close > 1
                && text[end + 1..end + close]
                    .chars()
                    .all(|c| c.is_ascii_alphabetic() || c == '_')
            {
                end += close + 1;
            } else {
                break;
            }
        }
        let next = bytes.get(end).copied();
        // A following `:` marks a crate path (`tachyk_store::Store`).
        let terminated = next != Some(b':');
        let token = text[start..end].trim_end_matches('_');
        if terminated && token.len() > "tachyk_".len() {
            out.push(token.to_string());
        }
        i = end.max(start + 1);
    }
    out
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs")
            && path.components().any(|c| c.as_os_str() == "src")
        {
            out.push(path);
        }
    }
    Ok(())
}

impl MetricCatalog {
    /// Builds the catalog from `# HELP`/`# TYPE` lines and emitted samples in
    /// the Rust sources under `crates/`.
    pub fn from_sources(root: &Path) -> std::io::Result<Self> {
        let mut files = Vec::new();
        collect_rs_files(&root.join("crates"), &mut files)?;
        files.sort();
        let mut catalog = MetricCatalog::default();
        for file in files {
            let text = fs::read_to_string(&file)?;
            catalog.add_source(&text);
        }
        Ok(catalog)
    }

    fn add_source(&mut self, text: &str) {
        for line in text.lines() {
            // Prometheus declarations.
            if line.contains("# HELP tachyk_") || line.contains("# TYPE tachyk_") {
                for token in metric_tokens(line) {
                    self.add_name(&token);
                }
                continue;
            }
            // Emitted samples and metric-name constants: a string literal
            // whose content starts with the metric name, for example
            // `"tachyk_store_revision {}"` or `"tachyk_cni_operations_total{..."`.
            let mut rest = line;
            while let Some(open) = rest.find('"') {
                let after = &rest[open + 1..];
                let Some(close) = after.find('"') else { break };
                let literal = &after[..close];
                if literal.starts_with("tachyk_") {
                    for token in metric_tokens(literal) {
                        self.add_name(&token);
                    }
                }
                rest = &after[close + 1..];
            }
        }
    }

    fn add_name(&mut self, name: &str) {
        if name.contains('{') {
            let parts: Vec<String> = split_placeholders(name);
            if !self.patterns.contains(&parts) {
                self.patterns.push(parts);
            }
        } else {
            self.exact.insert(name.to_string());
        }
    }

    /// Number of distinct metric names and patterns in the catalog.
    pub fn len(&self) -> usize {
        self.exact.len() + self.patterns.len()
    }

    /// Returns true when `name` is declared by the codebase.
    pub fn contains(&self, name: &str) -> bool {
        if self.exact.contains(name) {
            return true;
        }
        // Summaries and histograms expose `_sum`, `_count`, and `_bucket`
        // samples of a declared base name.
        for suffix in ["_sum", "_count", "_bucket"] {
            if let Some(base) = name.strip_suffix(suffix)
                && self.exact.contains(base)
            {
                return true;
            }
        }
        self.patterns.iter().any(|p| matches_pattern(p, name))
    }
}

fn split_placeholders(name: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = name;
    while let Some(open) = rest.find('{') {
        parts.push(rest[..open].to_string());
        match rest[open..].find('}') {
            Some(close) => rest = &rest[open + close + 1..],
            None => {
                rest = "";
                break;
            }
        }
    }
    parts.push(rest.to_string());
    parts
}

fn matches_pattern(parts: &[String], name: &str) -> bool {
    if parts.len() < 2 {
        return false;
    }
    let Some(mut rest) = name.strip_prefix(parts[0].as_str()) else {
        return false;
    };
    for (idx, part) in parts.iter().enumerate().skip(1) {
        let last = idx == parts.len() - 1;
        if last {
            // The placeholder segment must be non-empty and label-safe.
            let Some(seg_len) = rest.len().checked_sub(part.len()) else {
                return false;
            };
            if !rest.ends_with(part.as_str()) || seg_len == 0 {
                return false;
            }
            return rest[..seg_len].chars().all(is_metric_char);
        }
        let Some(pos) = rest.find(part.as_str()) else {
            return false;
        };
        if pos == 0 || !rest[..pos].chars().all(is_metric_char) {
            return false;
        }
        rest = &rest[pos + part.len()..];
    }
    false
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

struct DashboardReport {
    problems: Vec<String>,
    panels: usize,
    metrics: BTreeSet<String>,
}

fn check_panels(
    file: &str,
    panels: &[Value],
    ids: &mut BTreeSet<i64>,
    report: &mut DashboardReport,
    catalog: &MetricCatalog,
) {
    for (idx, panel) in panels.iter().enumerate() {
        let Some(obj) = panel.as_object() else {
            report
                .problems
                .push(format!("{file}: panel #{idx} is not an object"));
            continue;
        };
        report.panels += 1;
        let label = obj
            .get("title")
            .and_then(Value::as_str)
            .map(|t| format!("panel `{t}`"))
            .unwrap_or_else(|| format!("panel #{idx}"));
        match obj.get("id").and_then(Value::as_i64) {
            Some(id) if ids.insert(id) => {}
            Some(id) => report
                .problems
                .push(format!("{file}: {label} reuses panel id {id}")),
            None => report
                .problems
                .push(format!("{file}: {label} has no integer `id`")),
        }
        let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if kind.is_empty() {
            report
                .problems
                .push(format!("{file}: {label} has no `type`"));
        }
        if obj
            .get("title")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            report
                .problems
                .push(format!("{file}: panel #{idx} has no `title`"));
        }
        let grid_ok = obj
            .get("gridPos")
            .and_then(Value::as_object)
            .is_some_and(|g| {
                ["h", "w", "x", "y"]
                    .iter()
                    .all(|k| g.get(*k).and_then(Value::as_i64).is_some())
            });
        if !grid_ok {
            report
                .problems
                .push(format!("{file}: {label} has no complete `gridPos`"));
        }
        if let Some(targets) = obj.get("targets") {
            match targets.as_array() {
                Some(targets) => {
                    for t in targets {
                        match t.get("expr").and_then(Value::as_str) {
                            Some(expr) if !expr.trim().is_empty() => {
                                for m in metric_tokens(expr) {
                                    if !catalog.contains(&m) {
                                        report.problems.push(format!(
                                            "{file}: {label} references `{m}`, which is not declared in crates/"
                                        ));
                                    }
                                    report.metrics.insert(m);
                                }
                            }
                            _ => report
                                .problems
                                .push(format!("{file}: {label} has a target without `expr`")),
                        }
                    }
                }
                None => report
                    .problems
                    .push(format!("{file}: {label} `targets` is not an array")),
            }
        } else if !matches!(kind, "row" | "text") {
            report
                .problems
                .push(format!("{file}: {label} has no `targets`"));
        }
        // Collapsed rows keep their children in a nested `panels` array.
        if let Some(nested) = obj.get("panels").and_then(Value::as_array) {
            check_panels(file, nested, ids, report, catalog);
        }
    }
}

fn check_dashboard(
    file: &str,
    text: &str,
    catalog: &MetricCatalog,
    uids: &mut BTreeMap<String, String>,
) -> DashboardReport {
    let mut report = DashboardReport {
        problems: Vec::new(),
        panels: 0,
        metrics: BTreeSet::new(),
    };
    let value: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            report.problems.push(format!("{file}: invalid JSON: {e}"));
            return report;
        }
    };
    let Some(obj) = value.as_object() else {
        report
            .problems
            .push(format!("{file}: top level is not a JSON object"));
        return report;
    };
    if obj
        .get("title")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        report.problems.push(format!("{file}: missing `title`"));
    }
    match obj.get("uid").and_then(Value::as_str) {
        Some(uid) if !uid.is_empty() => {
            if let Some(other) = uids.get(uid) {
                report
                    .problems
                    .push(format!("{file}: uid `{uid}` is also used by {other}"));
            } else {
                uids.insert(uid.to_string(), file.to_string());
            }
        }
        _ => report.problems.push(format!("{file}: missing `uid`")),
    }
    if obj.get("schemaVersion").and_then(Value::as_u64).is_none() {
        report
            .problems
            .push(format!("{file}: missing integer `schemaVersion`"));
    }
    if obj
        .get("templating")
        .and_then(|t| t.get("list"))
        .and_then(Value::as_array)
        .is_none()
    {
        report
            .problems
            .push(format!("{file}: missing `templating.list`"));
    }
    match obj.get("panels").and_then(Value::as_array) {
        Some(panels) if !panels.is_empty() => {
            let mut ids = BTreeSet::new();
            check_panels(file, panels, &mut ids, &mut report, catalog);
        }
        Some(_) => report.problems.push(format!("{file}: `panels` is empty")),
        None => report
            .problems
            .push(format!("{file}: missing `panels` array")),
    }
    if report.metrics.is_empty() && report.problems.is_empty() {
        report
            .problems
            .push(format!("{file}: no tachyk_* metric is referenced"));
    }
    report
}

/// Validates every dashboard and returns `(problems, summary lines)`.
pub fn validate(root: &Path) -> (Vec<String>, Vec<String>) {
    let mut problems = Vec::new();
    let mut summary = Vec::new();
    let catalog = match MetricCatalog::from_sources(root) {
        Ok(c) => c,
        Err(e) => {
            problems.push(format!("cannot read crates/: {e}"));
            return (problems, summary);
        }
    };
    if catalog.len() == 0 {
        problems.push("no tachyk_* metrics found in crates/".into());
    }
    let dir = root.join("dashboards");
    let mut files: Vec<PathBuf> = match fs::read_dir(&dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect(),
        Err(e) => {
            problems.push(format!("dashboards/: {e}"));
            return (problems, summary);
        }
    };
    files.sort();
    if files.is_empty() {
        problems.push("dashboards/: no *.json dashboards found".into());
    }
    let mut uids = BTreeMap::new();
    for path in &files {
        let file = rel(root, path);
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                problems.push(format!("{file}: {e}"));
                continue;
            }
        };
        let report = check_dashboard(&file, &text, &catalog, &mut uids);
        summary.push(format!(
            "{file}: {} panel(s), {} metric(s)",
            report.panels,
            report.metrics.len()
        ));
        problems.extend(report.problems);
    }
    summary.push(format!(
        "{} dashboard(s) checked against {} metric name(s) declared in crates/",
        files.len(),
        catalog.len()
    ));
    (problems, summary)
}

/// Runs the dashboard check and prints the result.
pub fn check(root: &Path) -> bool {
    let (problems, summary) = validate(root);
    for line in &summary {
        println!("dashboards-check: {line}");
    }
    for p in &problems {
        eprintln!("dashboards-check: {p}");
    }
    if problems.is_empty() {
        println!("dashboards-check: ok");
        true
    } else {
        eprintln!("dashboards-check: {} problem(s)", problems.len());
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> MetricCatalog {
        let mut c = MetricCatalog::default();
        c.add_source(
            "out.push_str(\"# TYPE tachyk_store_revision gauge\\n\");\n"
                .to_string()
                .as_str(),
        );
        c.add_source(
            r####"
            out.push_str("# HELP tachyk_http_request_duration_seconds HTTP request latency.\n");
            let _ = writeln!(out, "tachyk_http_request_duration_seconds_sum {s}");
            let _ = writeln!(out, "# TYPE tachyk_node_pressure_{res}_some_avg10 gauge");
            let x = tachyk_store::Store;
            "####,
        );
        c
    }

    #[test]
    fn catalog_reads_declarations_and_samples() {
        let c = catalog();
        assert!(c.contains("tachyk_store_revision"));
        assert!(c.contains("tachyk_http_request_duration_seconds"));
        assert!(c.contains("tachyk_http_request_duration_seconds_sum"));
        assert!(c.contains("tachyk_node_pressure_cpu_some_avg10"));
        assert!(c.contains("tachyk_node_pressure_memory_some_avg10"));
        assert!(!c.contains("tachyk_node_pressure__some_avg10"));
        assert!(!c.contains("tachyk_store"));
        assert!(!c.contains("tachyk_raft_term"));
    }

    #[test]
    fn tokens_skip_crate_paths_and_keep_placeholders() {
        assert_eq!(
            metric_tokens("sum(rate(tachyk_http_requests_total[5m])) / on() tachyk_store_revision"),
            vec![
                "tachyk_http_requests_total".to_string(),
                "tachyk_store_revision".to_string()
            ]
        );
        assert!(metric_tokens("use tachyk_store::Store;").is_empty());
        assert_eq!(
            metric_tokens("tachyk_node_pressure_{res}_full_avg10"),
            vec!["tachyk_node_pressure_{res}_full_avg10".to_string()]
        );
    }

    fn dashboard(expr: &str) -> String {
        format!(
            r#"{{"title":"t","uid":"u","schemaVersion":39,"templating":{{"list":[]}},
            "panels":[{{"id":1,"type":"stat","title":"p","gridPos":{{"h":4,"w":6,"x":0,"y":0}},
            "targets":[{{"expr":{expr:?}}}]}}]}}"#
        )
    }

    #[test]
    fn valid_dashboard_passes() {
        let mut uids = BTreeMap::new();
        let r = check_dashboard(
            "d.json",
            &dashboard("tachyk_store_revision"),
            &catalog(),
            &mut uids,
        );
        assert!(r.problems.is_empty(), "{:?}", r.problems);
    }

    #[test]
    fn unknown_metric_and_invalid_json_fail() {
        let mut uids = BTreeMap::new();
        let r = check_dashboard(
            "d.json",
            &dashboard("tachyk_raft_term"),
            &catalog(),
            &mut uids,
        );
        assert!(r.problems.iter().any(|p| p.contains("tachyk_raft_term")));
        let r = check_dashboard("bad.json", "{not json", &catalog(), &mut uids);
        assert!(r.problems.iter().any(|p| p.contains("invalid JSON")));
    }

    #[test]
    fn duplicate_uid_fails() {
        let mut uids = BTreeMap::new();
        check_dashboard(
            "a.json",
            &dashboard("tachyk_store_revision"),
            &catalog(),
            &mut uids,
        );
        let r = check_dashboard(
            "b.json",
            &dashboard("tachyk_store_revision"),
            &catalog(),
            &mut uids,
        );
        assert!(r.problems.iter().any(|p| p.contains("also used by")));
    }

    #[test]
    fn repository_dashboards_are_valid() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let (problems, _) = validate(root);
        assert!(problems.is_empty(), "{problems:?}");
    }
}
