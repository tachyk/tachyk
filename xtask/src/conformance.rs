//! Conformance history publishing.
//!
//! `cargo xtask conformance-report --junit <junit_01.xml> --commit <sha>
//! --version <version> --date <date> --infra <description>` reads a
//! hydrophone or sonobuoy JUnit XML report of the Kubernetes
//! `[Conformance]` suite, appends one record to
//! `docs/conformance-history.json`, and regenerates the generated history
//! block in `docs/conformance.md`.
//!
//! `cargo xtask conformance-report --check` verifies that the generated
//! block in `docs/conformance.md` matches the history file.
//!
//! `cargo xtask conformance-lab <provision|run|collect|cleanup>` drives a
//! temporary three-node Hetzner Cloud cluster for scheduled runs.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

mod lab;

pub const HISTORY_PATH: &str = "docs/conformance-history.json";
pub const DOC_PATH: &str = "docs/conformance.md";
pub const BLOCK_START: &str = "<!-- conformance-history:start -->";
pub const BLOCK_END: &str = "<!-- conformance-history:end -->";
const EXPECTED_CONFORMANCE_SPECS: usize = 467;

const USAGE: &str = "usage: cargo xtask conformance-report (--junit <file> --commit <sha> --version <version> --date <date> --infra <description> [--trigger <name>] [--run-url <url>] [--history <path>] [--doc <path>] [--dry-run] [--out-dir <dir>] | --check [--history <path>] [--doc <path>] | --changed-since <history-before.json> [--history <path>] | --render [--history <path>] [--doc <path>])";

// JUnit parsing

#[derive(Debug, Clone, PartialEq, Eq)]
struct Element {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Element>,
}

impl Element {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

struct XmlParser<'a> {
    s: &'a str,
    i: usize,
}

fn decode_entities(raw: &str) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let Some(end) = after.find(';') else {
            return Err("unterminated entity reference".into());
        };
        let ent = &after[..end];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let code = if let Some(hex) = ent.strip_prefix("#x").or(ent.strip_prefix("#X")) {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = ent.strip_prefix('#') {
                    dec.parse::<u32>().ok()
                } else {
                    return Err(format!("unsupported entity reference &{ent};"));
                };
                match code.and_then(char::from_u32) {
                    Some(c) => out.push(c),
                    None => return Err(format!("invalid character reference &{ent};")),
                }
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

impl<'a> XmlParser<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }

    fn skip_misc(&mut self) -> Result<(), String> {
        loop {
            let before = self.i;
            self.i += self.rest().len() - self.rest().trim_start().len();
            let r = self.rest();
            if r.starts_with("<?") {
                let end = r.find("?>").ok_or("unterminated processing instruction")?;
                self.i += end + 2;
            } else if r.starts_with("<!--") {
                let end = r.find("-->").ok_or("unterminated comment")?;
                self.i += end + 3;
            } else if r.starts_with("<!DOCTYPE") || r.starts_with("<!doctype") {
                let end = r.find('>').ok_or("unterminated DOCTYPE")?;
                self.i += end + 1;
            }
            if self.i == before {
                return Ok(());
            }
        }
    }

    fn name(&mut self) -> Result<String, String> {
        let r = self.rest();
        let len = r
            .find(|c: char| c.is_whitespace() || c == '/' || c == '>' || c == '=')
            .unwrap_or(r.len());
        if len == 0 {
            return Err(format!("expected a name at byte {}", self.i));
        }
        let n = r[..len].to_string();
        self.i += len;
        Ok(n)
    }

    fn skip_ws(&mut self) {
        self.i += self.rest().len() - self.rest().trim_start().len();
    }

    /// Parses one element starting at `<`. Returns the element.
    fn element(&mut self, depth: usize) -> Result<Element, String> {
        if depth > 64 {
            return Err("XML nesting deeper than 64 levels".into());
        }
        if !self.rest().starts_with('<') {
            return Err(format!("expected '<' at byte {}", self.i));
        }
        self.i += 1;
        let name = self.name()?;
        let mut attrs = Vec::new();
        let self_closing;
        loop {
            self.skip_ws();
            let r = self.rest();
            if r.starts_with("/>") {
                self.i += 2;
                self_closing = true;
                break;
            }
            if r.starts_with('>') {
                self.i += 1;
                self_closing = false;
                break;
            }
            if r.is_empty() {
                return Err(format!("unterminated <{name}> tag"));
            }
            let key = self.name()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err(format!("expected '=' after attribute {key}"));
            }
            self.i += 1;
            self.skip_ws();
            let quote = self.rest().chars().next().unwrap_or(' ');
            if quote != '"' && quote != '\'' {
                return Err(format!("attribute {key} value is not quoted"));
            }
            self.i += 1;
            let r = self.rest();
            let end = r
                .find(quote)
                .ok_or_else(|| format!("unterminated value of attribute {key}"))?;
            let value = decode_entities(&r[..end])?;
            self.i += end + 1;
            attrs.push((key, value));
        }
        let mut children = Vec::new();
        if !self_closing {
            loop {
                let r = self.rest();
                if r.is_empty() {
                    return Err(format!("missing </{name}>"));
                }
                if r.starts_with("</") {
                    self.i += 2;
                    let close = self.name()?;
                    self.skip_ws();
                    if !self.rest().starts_with('>') {
                        return Err(format!("malformed closing tag </{close}"));
                    }
                    self.i += 1;
                    if close != name {
                        return Err(format!("closing tag </{close}> does not match <{name}>"));
                    }
                    break;
                } else if r.starts_with("<!--") {
                    let end = r.find("-->").ok_or("unterminated comment")?;
                    self.i += end + 3;
                } else if r.starts_with("<![CDATA[") {
                    let end = r.find("]]>").ok_or("unterminated CDATA section")?;
                    self.i += end + 3;
                } else if r.starts_with("<?") {
                    let end = r.find("?>").ok_or("unterminated processing instruction")?;
                    self.i += end + 2;
                } else if r.starts_with('<') {
                    children.push(self.element(depth + 1)?);
                } else {
                    let end = r.find('<').unwrap_or(r.len());
                    self.i += end;
                }
            }
        }
        Ok(Element {
            name,
            attrs,
            children,
        })
    }
}

fn parse_xml(text: &str) -> Result<Element, String> {
    let mut p = XmlParser { s: text, i: 0 };
    p.skip_misc()?;
    let root = p.element(0)?;
    p.skip_misc()?;
    if !p.rest().trim().is_empty() {
        return Err("unexpected content after the root element".into());
    }
    Ok(root)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SuiteResult {
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub failed_tests: Vec<String>,
    pub skipped_tests: Vec<String>,
}

impl SuiteResult {
    pub fn total(&self) -> usize {
        self.passed + self.failed + self.skipped
    }
}

fn collect_cases(el: &Element, out: &mut Vec<(String, Outcome)>) {
    if el.name == "testcase" {
        let name = el.attr("name").unwrap_or_default().to_string();
        let has = |tag: &str| el.children.iter().any(|c| c.name == tag);
        let status = el.attr("status").unwrap_or_default();
        let outcome = if has("failure") || has("error") || status == "failed" || status == "error" {
            Outcome::Failed
        } else if has("skipped") || status == "skipped" {
            Outcome::Skipped
        } else {
            Outcome::Passed
        };
        out.push((name, outcome));
        return;
    }
    for c in &el.children {
        collect_cases(c, out);
    }
}

/// Summarizes the `[Conformance]` specs in a JUnit XML report.
pub fn summarize_junit(text: &str) -> Result<SuiteResult, String> {
    let root = parse_xml(text).map_err(|e| format!("invalid JUnit XML: {e}"))?;
    if root.name != "testsuites" && root.name != "testsuite" {
        return Err(format!(
            "not a JUnit report: root element is <{}>, expected <testsuites> or <testsuite>",
            root.name
        ));
    }
    let mut cases = Vec::new();
    collect_cases(&root, &mut cases);
    let mut result = SuiteResult::default();
    for (name, outcome) in cases {
        if !name.contains("[Conformance]") {
            continue;
        }
        match outcome {
            Outcome::Passed => result.passed += 1,
            Outcome::Failed => {
                result.failed += 1;
                result.failed_tests.push(name);
            }
            Outcome::Skipped => {
                result.skipped += 1;
                result.skipped_tests.push(name);
            }
        }
    }
    if result.total() == 0 {
        return Err("the JUnit report contains no [Conformance] specs".into());
    }
    result.failed_tests.sort();
    result.skipped_tests.sort();
    Ok(result)
}

// History

#[derive(Debug, Clone, PartialEq)]
pub struct RunRecord {
    pub date: String,
    pub commit: Option<String>,
    pub version: String,
    pub infra: String,
    pub trigger: Option<String>,
    pub run_url: Option<String>,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub total: usize,
    pub failed_tests: Vec<String>,
    pub skipped_tests: Vec<String>,
}

fn str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string)
}

fn usize_field(v: &Value, key: &str) -> Result<usize, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .ok_or_else(|| format!("history record is missing numeric field `{key}`"))
}

fn str_list(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

impl RunRecord {
    fn from_json(v: &Value) -> Result<Self, String> {
        Ok(Self {
            date: str_field(v, "date").ok_or("history record is missing `date`")?,
            commit: str_field(v, "commit"),
            version: str_field(v, "version").ok_or("history record is missing `version`")?,
            infra: str_field(v, "infra").ok_or("history record is missing `infra`")?,
            trigger: str_field(v, "trigger"),
            run_url: str_field(v, "runUrl"),
            passed: usize_field(v, "passed")?,
            failed: usize_field(v, "failed")?,
            skipped: v.get("skipped").and_then(Value::as_u64).unwrap_or(0) as usize,
            total: usize_field(v, "total")?,
            failed_tests: str_list(v, "failedTests"),
            skipped_tests: str_list(v, "skippedTests"),
        })
    }

    fn to_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("date".into(), json!(self.date));
        m.insert(
            "commit".into(),
            self.commit.as_ref().map_or(Value::Null, |c| json!(c)),
        );
        m.insert("version".into(), json!(self.version));
        m.insert("infra".into(), json!(self.infra));
        if let Some(t) = &self.trigger {
            m.insert("trigger".into(), json!(t));
        }
        if let Some(u) = &self.run_url {
            m.insert("runUrl".into(), json!(u));
        }
        m.insert("passed".into(), json!(self.passed));
        m.insert("failed".into(), json!(self.failed));
        m.insert("skipped".into(), json!(self.skipped));
        m.insert("total".into(), json!(self.total));
        m.insert("failedTests".into(), json!(self.failed_tests));
        m.insert("skippedTests".into(), json!(self.skipped_tests));
        Value::Object(m)
    }

    /// Two runs have the same result when the counts and the failed and
    /// skipped spec lists agree.
    fn same_result(&self, other: &Self) -> bool {
        self.passed == other.passed
            && self.failed == other.failed
            && self.skipped == other.skipped
            && self.total == other.total
            && self.failed_tests == other.failed_tests
            && self.skipped_tests == other.skipped_tests
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct History {
    pub suite: String,
    pub runner: String,
    pub image: String,
    pub runs: Vec<RunRecord>,
}

impl History {
    fn parse(text: &str) -> Result<Self, String> {
        let v: Value =
            serde_json::from_str(text).map_err(|e| format!("invalid history JSON: {e}"))?;
        let runs = v
            .get("runs")
            .and_then(Value::as_array)
            .ok_or("history JSON is missing the `runs` array")?
            .iter()
            .map(RunRecord::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            suite: str_field(&v, "suite").unwrap_or_else(|| "Kubernetes [Conformance]".into()),
            runner: str_field(&v, "runner").unwrap_or_else(|| "hydrophone".into()),
            image: str_field(&v, "conformanceImage")
                .unwrap_or_else(|| "registry.k8s.io/conformance:v1.38.0".into()),
            runs,
        })
    }

    fn to_json_string(&self) -> String {
        let v = json!({
            "schemaVersion": 1,
            "suite": self.suite,
            "runner": self.runner,
            "conformanceImage": self.image,
            "runs": self.runs.iter().map(RunRecord::to_json).collect::<Vec<_>>(),
        });
        serde_json::to_string_pretty(&v).unwrap_or_default() + "\n"
    }
}

fn load_history(path: &Path) -> Result<History, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => History::parse(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(History {
            suite: "Kubernetes v1.38.0 [Conformance]".into(),
            runner: "hydrophone".into(),
            image: "registry.k8s.io/conformance:v1.38.0".into(),
            runs: Vec::new(),
        }),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

// Markdown

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn short_commit(c: &str) -> String {
    c.chars().take(12).collect()
}

/// Renders the generated history block (without the marker lines).
pub fn render_block(history: &History) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Recorded runs of `{}` with `{}` and `{}`.\n",
        history.suite, history.runner, history.image
    ));
    out.push_str(
        "This block is generated from [conformance-history.json](conformance-history.json) by\n`cargo xtask conformance-report`; do not edit it by hand.\n\n",
    );
    out.push_str("| # | Date (UTC) | Commit | tachyk build | Cluster | Passed | Failed | Skipped | Total |\n");
    out.push_str("| ---: | --- | --- | --- | --- | ---: | ---: | ---: | ---: |\n");
    for (i, r) in history.runs.iter().enumerate() {
        let commit = match &r.commit {
            Some(c) => format!(
                "[`{}`](https://github.com/tachyk/tachyk/commit/{c})",
                short_commit(c)
            ),
            None => "not recorded".to_string(),
        };
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            i + 1,
            md_cell(&r.date),
            commit,
            md_cell(&r.version),
            md_cell(&r.infra),
            r.passed,
            r.failed,
            r.skipped,
            r.total
        ));
    }
    for (i, r) in history.runs.iter().enumerate() {
        if r.failed_tests.is_empty() && r.skipped_tests.is_empty() {
            continue;
        }
        out.push('\n');
        if !r.failed_tests.is_empty() {
            out.push_str(&format!(
                "<details>\n<summary>Run {}: {} failed spec(s)</summary>\n\n",
                i + 1,
                r.failed_tests.len()
            ));
            for t in &r.failed_tests {
                out.push_str(&format!("- {}\n", md_cell(t)));
            }
            out.push_str("\n</details>\n");
        }
        if !r.skipped_tests.is_empty() {
            out.push_str(&format!(
                "\n<details>\n<summary>Run {}: {} skipped conformance spec(s)</summary>\n\n",
                i + 1,
                r.skipped_tests.len()
            ));
            for t in &r.skipped_tests {
                out.push_str(&format!("- {}\n", md_cell(t)));
            }
            out.push_str("\n</details>\n");
        }
    }
    out
}

const SUMMARY_PREFIX: &str = "| Kubernetes Full Cluster E2E, ";

fn summary_date(date: &str) -> String {
    // "2026-12-25 23:08 to 2026-12-26 00:30" -> "2026-12-26"; otherwise the
    // first whitespace-separated token.
    let is_date = |t: &str| {
        t.len() == 10
            && t.char_indices().all(|(i, c)| {
                if i == 4 || i == 7 {
                    c == '-'
                } else {
                    c.is_ascii_digit()
                }
            })
    };
    if let Some((_, end)) = date.rsplit_once(" to ")
        && let Some(day) = end.split_whitespace().next()
        && is_date(day)
    {
        return day.to_string();
    }
    date.split_whitespace().next().unwrap_or(date).to_string()
}

/// Rewrites the full-cluster rows of the "Verification Summary" table so
/// they list the same runs as the history.
fn sync_summary(doc: &str, history: &History) -> String {
    let lines: Vec<&str> = doc.lines().collect();
    let Some(first) = lines.iter().position(|l| l.starts_with(SUMMARY_PREFIX)) else {
        return doc.to_string();
    };
    let mut last = first;
    while last + 1 < lines.len() && lines[last + 1].starts_with(SUMMARY_PREFIX) {
        last += 1;
    }
    let count = history.runs.len();
    let mut rows = Vec::new();
    for (i, r) in history.runs.iter().enumerate() {
        let latest = if i + 1 == count && count > 0 {
            " (latest complete run)"
        } else {
            ""
        };
        rows.push(format!(
            "| Kubernetes Full Cluster E2E, {}{} | `hydrophone --kubeconfig ... --conformance` | **{} / {} passed** ({} failed) |",
            summary_date(&r.date),
            latest,
            r.passed,
            r.total,
            r.failed
        ));
    }
    let mut out: Vec<String> = lines[..first].iter().map(|s| s.to_string()).collect();
    out.extend(rows);
    out.extend(lines[last + 1..].iter().map(|s| s.to_string()));
    let mut joined = out.join("\n");
    if doc.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

/// Replaces the generated block in the document.
pub fn splice_block(doc: &str, block: &str) -> Result<String, String> {
    let start = doc
        .find(BLOCK_START)
        .ok_or_else(|| format!("{DOC_PATH}: missing marker {BLOCK_START}"))?;
    let end = doc
        .find(BLOCK_END)
        .ok_or_else(|| format!("{DOC_PATH}: missing marker {BLOCK_END}"))?;
    if end < start {
        return Err(format!(
            "{DOC_PATH}: {BLOCK_END} appears before {BLOCK_START}"
        ));
    }
    let mut out = String::new();
    out.push_str(&doc[..start + BLOCK_START.len()]);
    out.push('\n');
    out.push_str(block);
    out.push_str(&doc[end..]);
    Ok(out)
}

fn current_block(doc: &str) -> Option<&str> {
    let start = doc.find(BLOCK_START)? + BLOCK_START.len();
    let end = doc.find(BLOCK_END)?;
    if end < start {
        return None;
    }
    Some(
        doc[start..end]
            .trim_start_matches('\n')
            .trim_end_matches('\n'),
    )
    .map(|s| s.strip_prefix('\n').unwrap_or(s))
}

// Command

#[derive(Default)]
struct Options {
    junit: Option<String>,
    commit: Option<String>,
    version: Option<String>,
    date: Option<String>,
    infra: Option<String>,
    trigger: Option<String>,
    run_url: Option<String>,
    history: Option<String>,
    doc: Option<String>,
    out_dir: Option<String>,
    changed_since: Option<String>,
    dry_run: bool,
    check: bool,
    render: bool,
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut value = |name: &str| -> Result<String, String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match a {
            "--junit" => o.junit = Some(value(a)?),
            "--commit" => o.commit = Some(value(a)?),
            "--version" => o.version = Some(value(a)?),
            "--date" => o.date = Some(value(a)?),
            "--infra" => o.infra = Some(value(a)?),
            "--trigger" => o.trigger = Some(value(a)?),
            "--run-url" => o.run_url = Some(value(a)?),
            "--history" => o.history = Some(value(a)?),
            "--doc" => o.doc = Some(value(a)?),
            "--out-dir" => o.out_dir = Some(value(a)?),
            "--changed-since" => o.changed_since = Some(value(a)?),
            "--dry-run" => o.dry_run = true,
            "--check" => o.check = true,
            "--render" => o.render = true,
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }
    Ok(o)
}

fn resolve(root: &Path, p: Option<&String>, default: &str) -> PathBuf {
    match p {
        Some(p) if Path::new(p).is_absolute() => PathBuf::from(p),
        Some(p) => root.join(p),
        None => root.join(default),
    }
}

fn valid_commit(c: &str) -> bool {
    (7..=40).contains(&c.len()) && c.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn run_check(history_path: &Path, doc_path: &Path) -> bool {
    let history = match load_history(history_path) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("conformance-report: {e}");
            return false;
        }
    };
    let doc = match std::fs::read_to_string(doc_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!(
                "conformance-report: cannot read {}: {e}",
                doc_path.display()
            );
            return false;
        }
    };
    let expected = render_block(&history);
    if sync_summary(&doc, &history) != doc {
        eprintln!(
            "conformance-report: the full-cluster rows of the verification summary in {} do not match {}",
            doc_path.display(),
            history_path.display()
        );
        return false;
    }
    match current_block(&doc) {
        Some(actual) if actual == expected.trim_end_matches('\n') => {
            println!(
                "conformance-report: {} matches {} ({} run(s))",
                doc_path.display(),
                history_path.display(),
                history.runs.len()
            );
            true
        }
        Some(_) => {
            eprintln!(
                "conformance-report: the generated block in {} is out of date; regenerate it from {}",
                doc_path.display(),
                history_path.display()
            );
            false
        }
        None => {
            eprintln!(
                "conformance-report: {} has no generated block between {BLOCK_START} and {BLOCK_END}",
                doc_path.display()
            );
            false
        }
    }
}

/// Prints `changed=true|false`: whether the newest run in the current
/// history has a different result from the newest run in an earlier copy.
fn run_changed_since(history_path: &Path, before: &Path) -> bool {
    let now = match load_history(history_path) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("conformance-report: {e}");
            return false;
        }
    };
    let old = match load_history(before) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("conformance-report: {e}");
            return false;
        }
    };
    let changed = match (now.runs.last(), old.runs.last()) {
        (Some(n), Some(o)) => !n.same_result(o),
        (Some(_), None) => true,
        (None, _) => false,
    };
    println!("changed={changed}");
    if let Ok(path) = std::env::var("GITHUB_OUTPUT") {
        use std::io::Write;
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| writeln!(f, "changed={changed}"));
    }
    true
}

fn run_report(root: &Path, o: &Options) -> bool {
    let required = |v: &Option<String>, name: &str| -> Result<String, String> {
        v.clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| format!("{name} is required"))
    };
    let parsed = (|| -> Result<(PathBuf, RunRecord), String> {
        let junit = required(&o.junit, "--junit")?;
        let commit = required(&o.commit, "--commit")?;
        if !valid_commit(&commit) {
            return Err(format!(
                "--commit `{commit}` is not a hexadecimal git commit id (7 to 40 characters)"
            ));
        }
        let version = required(&o.version, "--version")?;
        let date = required(&o.date, "--date")?;
        let infra = required(&o.infra, "--infra")?;
        let junit_path = resolve(root, Some(&junit), "");
        let text = std::fs::read_to_string(&junit_path)
            .map_err(|e| format!("cannot read {}: {e}", junit_path.display()))?;
        let s = summarize_junit(&text).map_err(|e| format!("{}: {e}", junit_path.display()))?;
        let record = RunRecord {
            date,
            commit: Some(commit.to_ascii_lowercase()),
            version,
            infra,
            trigger: o.trigger.clone(),
            run_url: o.run_url.clone(),
            passed: s.passed,
            failed: s.failed,
            skipped: s.skipped,
            total: s.total(),
            failed_tests: s.failed_tests,
            skipped_tests: s.skipped_tests,
        };
        Ok((junit_path, record))
    })();
    let (_, record) = match parsed {
        Ok(v) => v,
        Err(e) => {
            eprintln!("conformance-report: {e}");
            eprintln!("{USAGE}");
            return false;
        }
    };

    let history_path = resolve(root, o.history.as_ref(), HISTORY_PATH);
    let doc_path = resolve(root, o.doc.as_ref(), DOC_PATH);
    let mut history = match load_history(&history_path) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("conformance-report: {e}");
            return false;
        }
    };
    let duplicate = history
        .runs
        .iter()
        .any(|r| r.commit == record.commit && r.date == record.date && r.same_result(&record));
    let changed = history
        .runs
        .last()
        .is_none_or(|last| !last.same_result(&record));
    if !duplicate {
        history.runs.push(record.clone());
    }
    let block = render_block(&history);
    let doc = match std::fs::read_to_string(&doc_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!(
                "conformance-report: cannot read {}: {e}",
                doc_path.display()
            );
            return false;
        }
    };
    let new_doc = match splice_block(&doc, &block).map(|d| sync_summary(&d, &history)) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("conformance-report: {e}");
            return false;
        }
    };

    println!(
        "conformance-report: {} passed, {} failed, {} skipped, {} total",
        record.passed, record.failed, record.skipped, record.total
    );
    if record.total != EXPECTED_CONFORMANCE_SPECS {
        println!(
            "conformance-report: warning: {} conformance specs found, expected {EXPECTED_CONFORMANCE_SPECS} for the Kubernetes v1.38 suite",
            record.total
        );
    }
    for t in &record.failed_tests {
        println!("  failed: {t}");
    }
    println!(
        "conformance-report: result {} the latest recorded run{}",
        if changed { "differs from" } else { "matches" },
        if duplicate {
            " (record already present, not appended)"
        } else {
            ""
        }
    );

    let (history_target, doc_target) = if o.dry_run {
        let dir = resolve(root, o.out_dir.as_ref(), "target/conformance-report");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            eprintln!("conformance-report: cannot create {}: {e}", dir.display());
            return false;
        }
        println!(
            "conformance-report: dry run, writing previews to {} without changing {} or {}",
            dir.display(),
            history_path.display(),
            doc_path.display()
        );
        (
            dir.join("conformance-history.json"),
            dir.join("conformance.md"),
        )
    } else {
        (history_path, doc_path)
    };
    if let Err(e) = std::fs::write(&history_target, history.to_json_string()) {
        eprintln!(
            "conformance-report: cannot write {}: {e}",
            history_target.display()
        );
        return false;
    }
    if let Err(e) = std::fs::write(&doc_target, new_doc) {
        eprintln!(
            "conformance-report: cannot write {}: {e}",
            doc_target.display()
        );
        return false;
    }
    if !o.dry_run
        && o.history.is_none()
        && o.doc.is_none()
        && let Err(e) = crate::drift::sync_surfaces(root)
    {
        eprintln!("conformance-report: cannot update README.md and ROADMAP.md: {e}");
        return false;
    }
    println!("conformance-report: wrote {}", history_target.display());
    println!("conformance-report: wrote {}", doc_target.display());
    if let Ok(path) = std::env::var("GITHUB_OUTPUT") {
        use std::io::Write;
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| writeln!(f, "changed={changed}\nappended={}", !duplicate));
    }
    true
}

pub fn run(root: &Path, args: &[String]) -> bool {
    let o = match parse_options(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("conformance-report: {e}");
            eprintln!("{USAGE}");
            return false;
        }
    };
    if o.render {
        let history_path = resolve(root, o.history.as_ref(), HISTORY_PATH);
        let doc_path = resolve(root, o.doc.as_ref(), DOC_PATH);
        let result = load_history(&history_path).and_then(|h| {
            let doc = std::fs::read_to_string(&doc_path)
                .map_err(|e| format!("cannot read {}: {e}", doc_path.display()))?;
            let new_doc = sync_summary(&splice_block(&doc, &render_block(&h))?, &h);
            std::fs::write(&doc_path, new_doc)
                .map_err(|e| format!("cannot write {}: {e}", doc_path.display()))
        });
        return match result {
            Ok(()) => {
                println!("conformance-report: rendered {}", doc_path.display());
                true
            }
            Err(e) => {
                eprintln!("conformance-report: {e}");
                false
            }
        };
    }
    if o.check {
        return run_check(
            &resolve(root, o.history.as_ref(), HISTORY_PATH),
            &resolve(root, o.doc.as_ref(), DOC_PATH),
        );
    }
    if let Some(before) = &o.changed_since {
        return run_changed_since(
            &resolve(root, o.history.as_ref(), HISTORY_PATH),
            &resolve(root, Some(before), ""),
        );
    }
    run_report(root, &o)
}

pub fn run_lab(root: &Path, args: &[String]) -> bool {
    lab::run(root, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../fixtures/junit_conformance_fixture.xml");

    #[test]
    fn summarizes_fixture_conformance_specs_only() {
        let s = summarize_junit(FIXTURE).unwrap();
        assert_eq!(s.passed, 3);
        assert_eq!(s.failed, 2);
        assert_eq!(s.skipped, 1);
        assert_eq!(s.total(), 6);
        assert_eq!(
            s.failed_tests,
            vec![
                "[It] [sig-apps] Daemon set should run and stop a daemon | pod [Conformance]".to_string(),
                "[It] [sig-network] Services should serve endpoints on same port and different ports [Conformance]".to_string(),
            ]
        );
        assert_eq!(
            s.skipped_tests,
            vec![
                "[It] [sig-node] Pods should support remote command execution [Conformance]"
                    .to_string()
            ]
        );
    }

    #[test]
    fn decodes_entities_in_spec_names() {
        let xml = r#"<testsuites><testsuite><testcase name="[It] reflector doesn&#39;t &amp; won&#x27;t [Conformance]" status="failed"><failure message="x"/></testcase></testsuite></testsuites>"#;
        let s = summarize_junit(xml).unwrap();
        assert_eq!(
            s.failed_tests,
            vec!["[It] reflector doesn't & won't [Conformance]"]
        );
    }

    #[test]
    fn rejects_reports_without_conformance_specs() {
        let xml = r#"<testsuites><testsuite><testcase name="[It] other" status="passed"/></testsuite></testsuites>"#;
        assert!(
            summarize_junit(xml)
                .unwrap_err()
                .contains("no [Conformance]")
        );
        assert!(
            summarize_junit("<html></html>")
                .unwrap_err()
                .contains("not a JUnit")
        );
        assert!(summarize_junit("<testsuites><testsuite>").is_err());
    }

    #[test]
    fn renders_and_splices_history_block() {
        let history = History {
            suite: "Kubernetes v1.38.0 [Conformance]".into(),
            runner: "hydrophone".into(),
            image: "registry.k8s.io/conformance:v1.38.0".into(),
            runs: vec![RunRecord {
                date: "2026-12-29".into(),
                commit: Some("0123456789abcdef0123456789abcdef01234567".into()),
                version: "development build".into(),
                infra: "3-node test".into(),
                trigger: None,
                run_url: None,
                passed: 3,
                failed: 2,
                skipped: 1,
                total: 6,
                failed_tests: vec!["a | b [Conformance]".into()],
                skipped_tests: vec![],
            }],
        };
        let block = render_block(&history);
        assert!(block.contains("| 1 | 2026-12-29 | [`0123456789ab`](https://github.com/tachyk/tachyk/commit/0123456789abcdef0123456789abcdef01234567) | development build | 3-node test | 3 | 2 | 1 | 6 |"));
        assert!(block.contains("<summary>Run 1: 1 failed spec(s)</summary>"));
        assert!(block.contains("- a \\ | b") || block.contains("- a \\| b"));
        let doc = format!("intro\n{BLOCK_START}\nold\n{BLOCK_END}\noutro\n");
        let spliced = splice_block(&doc, &block).unwrap();
        assert!(spliced.starts_with("intro\n"));
        assert!(spliced.ends_with(&format!("{BLOCK_END}\noutro\n")));
        assert!(!spliced.contains("old"));
        assert_eq!(current_block(&spliced), Some(block.trim_end_matches('\n')));
        assert!(splice_block("no markers", &block).is_err());
    }

    #[test]
    fn summary_dates_use_the_end_day_of_a_range() {
        assert_eq!(
            summary_date("2026-12-25 23:08 to 2026-12-26 00:30"),
            "2026-12-26"
        );
        assert_eq!(summary_date("2026-12-28 09:13 to 11:03"), "2026-12-28");
        assert_eq!(summary_date("2026-12-29 10:00 to 12:00"), "2026-12-29");
    }

    #[test]
    fn history_round_trip_keeps_null_commit() {
        let text = r#"{"schemaVersion":1,"suite":"s","runner":"hydrophone","conformanceImage":"i","runs":[{"date":"d","commit":null,"version":"v0.4.0","infra":"c","passed":467,"failed":0,"skipped":0,"total":467,"failedTests":[],"skippedTests":[]}]}"#;
        let h = History::parse(text).unwrap();
        assert_eq!(h.runs[0].commit, None);
        let again = History::parse(&h.to_json_string()).unwrap();
        assert_eq!(h, again);
    }

    #[test]
    fn report_updates_copies_and_dry_run_leaves_sources_alone() {
        let dir =
            std::env::temp_dir().join(format!("tachyk-conformance-report-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let history = dir.join("history.json");
        let doc = dir.join("doc.md");
        std::fs::write(&history, r#"{"runs":[]}"#).unwrap();
        std::fs::write(&doc, format!("{BLOCK_START}\n{BLOCK_END}\n")).unwrap();
        let fixture = dir.join("junit.xml");
        std::fs::write(&fixture, FIXTURE).unwrap();
        let args = |extra: &[&str]| -> Vec<String> {
            let mut v: Vec<String> = [
                "--junit",
                fixture.to_str().unwrap(),
                "--commit",
                "0123456789abcdef",
                "--version",
                "development build",
                "--date",
                "2026-12-29 10:00 to 12:00",
                "--infra",
                "fixture",
                "--history",
                history.to_str().unwrap(),
                "--doc",
                doc.to_str().unwrap(),
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            v.extend(extra.iter().map(|s| s.to_string()));
            v
        };
        let preview = dir.join("preview");
        assert!(run(
            &dir,
            &args(&["--dry-run", "--out-dir", preview.to_str().unwrap()])
        ));
        assert_eq!(std::fs::read_to_string(&history).unwrap(), r#"{"runs":[]}"#);
        assert!(preview.join("conformance-history.json").exists());

        assert!(run(&dir, &args(&[])));
        let h = load_history(&history).unwrap();
        assert_eq!(h.runs.len(), 1);
        assert_eq!(h.runs[0].failed, 2);
        assert!(run(&dir, &args(&["--check"])));
        // Re-recording the same run does not append a duplicate.
        assert!(run(&dir, &args(&[])));
        assert_eq!(load_history(&history).unwrap().runs.len(), 1);
        // Tampering with the document is detected by --check.
        let tampered = std::fs::read_to_string(&doc)
            .unwrap()
            .replace("| 3 | 2 |", "| 4 | 1 |");
        std::fs::write(&doc, tampered).unwrap();
        assert!(!run(&dir, &args(&["--check"])));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
