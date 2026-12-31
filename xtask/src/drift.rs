// Checks documentation against the CLI source, published release, and conformance evidence.

use crate::cli::Cli;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const RELEASE: &str = "docs/maintenance/release.json";
pub const CLI_REFERENCE: &str = "docs/cli.md";
pub const MATRIX: &str = "docs/maintenance/docs-update-matrix.md";
const TICK: char = '\u{60}';

fn read(root: &Path, file: &str, problems: &mut Vec<String>) -> String {
    match fs::read_to_string(root.join(file)) {
        Ok(s) => s,
        Err(e) => {
            problems.push(format!("{file}: cannot read: {e}"));
            String::new()
        }
    }
}

fn json(root: &Path, file: &str, problems: &mut Vec<String>) -> Value {
    let s = read(root, file, problems);
    match serde_json::from_str(&s) {
        Ok(v) => v,
        Err(e) => {
            problems.push(format!("{file}: invalid JSON: {e}"));
            Value::Null
        }
    }
}

fn relative(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\u{5c}', "/")
}

/// Markdown files outside build directories, in a stable order.
pub fn markdown_files(root: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for e in entries.filter_map(Result::ok) {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if name.starts_with('.') && name != ".github" {
                    continue;
                }
                if name == "target" || name == "node_modules" || name == "out" {
                    continue;
                }
                // Only scan known documentation areas.
                let r = relative(root, &p);
                let top = r.split('/').next().unwrap_or("");
                if [
                    "docs",
                    "appliance",
                    "assets",
                    "dashboards",
                    "templates",
                    "packaging",
                    "crates",
                    ".github",
                ]
                .contains(&top)
                {
                    walk(root, &p, out);
                }
            } else if p.extension().is_some_and(|e| e == "md") {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn normalize(s: &str) -> String {
    s.replace(TICK, "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn version_prefix(s: &str) -> String {
    let s = s.strip_prefix('v').unwrap_or(s);
    s.chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == 'x')
        .collect::<String>()
        .trim_end_matches('.')
        .to_string()
}

/// Every occurrence of a prefix must be followed by the expected version.
fn expect_after(
    file: &str,
    text: &str,
    prefix: &str,
    expected: &str,
    required: bool,
    problems: &mut Vec<String>,
) {
    let text = normalize(text);
    let mut found = false;
    for (pos, _) in text.match_indices(prefix) {
        let rest = &text[pos + prefix.len()..];
        let actual = version_prefix(rest);
        if actual.is_empty() {
            continue;
        }
        found = true;
        if actual != expected {
            problems.push(format!(
                "{file}: \"{prefix}\" is followed by {actual}, expected {expected}"
            ));
        }
    }
    if required && !found {
        problems.push(format!("{file}: missing statement \"{prefix}{expected}\""));
    }
}

fn workspace_version(root: &Path) -> Option<String> {
    let s = fs::read_to_string(root.join("Cargo.toml")).ok()?;
    let mut active = false;
    for line in s.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            active = t == "[workspace.package]";
        } else if active
            && let Some((k, v)) = t.split_once('=')
            && k.trim() == "version"
        {
            return Some(v.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn numeric(v: &str) -> Vec<u64> {
    v.split('-')
        .next()
        .unwrap_or("")
        .split('.')
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn check_release(root: &Path, problems: &mut Vec<String>) {
    let release = json(root, RELEASE, problems);
    let Some(version) = release["version"].as_str() else {
        problems.push(format!("{RELEASE}: missing version"));
        return;
    };
    let readme = read(root, "README.md", problems);
    match workspace_version(root) {
        Some(ws) => {
            // The workspace may describe a version that is being prepared but
            // has not been published yet.
            if numeric(&ws) < numeric(version) {
                problems.push(format!(
                    "Cargo.toml: workspace version {ws} is older than published release {version}"
                ));
            }
            expect_after("README.md", &readme, "> Status: ", &ws, true, problems);
        }
        None => problems.push("Cargo.toml: no workspace version".into()),
    }
    expect_after(
        "README.md",
        &readme,
        "The current release is ",
        version,
        true,
        problems,
    );

    let bin = release["linuxX86_64"]["binaryBytes"].as_u64();
    let archive = release["linuxX86_64"]["archiveBytes"].as_u64();
    match (bin, archive) {
        (Some(bin), Some(archive)) => {
            let mib = |n: u64| n as f64 / 1_048_576.0;
            let expected = format!(
                "The published v{version} Linux x86_64 executable is {} bytes ({:.2} MiB); its tar.gz download is {} bytes ({:.2} MiB).",
                thousands(bin),
                mib(bin),
                thousands(archive),
                mib(archive)
            );
            if !normalize(&readme).contains(&expected) {
                problems.push(format!(
                    "README.md: published binary information must read: {expected} (from {RELEASE})"
                ));
            }
            let appliance = read(root, "appliance/README.md", problems);
            let expected = format!(
                "{:.2} MiB for the v{version} Linux x86_64 release",
                mib(bin)
            );
            if !appliance.contains(&expected) {
                problems.push(format!(
                    "appliance/README.md: expected binary information \"{expected}\" (from {RELEASE})"
                ));
            }
        }
        _ => problems.push(format!("{RELEASE}: missing Linux x86_64 sizes")),
    }

    let mut parts = version.split('.');
    let series = format!(
        "{}.{}.x",
        parts.next().unwrap_or(""),
        parts.next().unwrap_or("")
    );
    let security = read(root, "SECURITY.md", problems);
    let mut supported = Vec::new();
    let mut in_section = false;
    for line in security.lines() {
        if line.starts_with("## ") {
            in_section = line.trim() == "## Supported versions";
        } else if in_section && line.trim_start().starts_with('|') {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            if cols.len() >= 3 && cols[2].eq_ignore_ascii_case("yes") {
                supported.push(cols[1].to_string());
            }
        }
    }
    if !supported.contains(&series) {
        problems.push(format!(
            "SECURITY.md: supported versions must include the published release series {series}"
        ));
    }

    for (file, prefix) in [
        ("packaging/homebrew/tachyk.rb", "version \""),
        ("flake.nix", "version = \""),
        ("packaging/deb/control", "Version: "),
        ("packaging/rpm/tachyk.spec", "Version: "),
    ] {
        let text = read(root, file, problems);
        let mut values = Vec::new();
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix(prefix) {
                let v = version_prefix(rest);
                if !v.is_empty() {
                    values.push(v);
                }
            }
        }
        if values.is_empty() || values.iter().any(|v| v != version) {
            problems.push(format!(
                "{file}: package version {values:?} does not match published release {version}"
            ));
        }
    }
    let sums = read(root, "packaging/checksums.txt", problems);
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        if !line.contains(&format!("tachyk-v{version}-")) {
            problems.push(format!(
                "packaging/checksums.txt: entry does not belong to published release {version}: {}",
                line.split_whitespace().nth(1).unwrap_or("")
            ));
        }
    }

    for (file, prefix) in [
        ("install.sh", "for example "),
        ("packaging/install.sh", "for example "),
        (".github/ISSUE_TEMPLATE/bug_report.yml", "placeholder: "),
        (
            "templates/ci/README.md",
            "Release tag to install, for example ",
        ),
        (
            ".github/workflows/reusable-deploy-tachyk.yml",
            "Release tag to install (for example ",
        ),
        ("templates/ci/deploy-tachyk-manifests.yml", "version: "),
        ("docs/autoscaling.md", "tachyk_version: "),
    ] {
        let text = read(root, file, problems);
        expect_after(file, &text, prefix, version, true, problems);
    }
}

fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|c| c.trim().to_string())
        .collect()
}

fn fraction(s: &str) -> Option<(u64, u64)> {
    let s = s.replace("**", "");
    let words: Vec<&str> = s.split_whitespace().collect();
    let joined = words.join(" ");
    let chars: Vec<char> = joined.chars().collect();
    for i in 0..chars.len() {
        if chars[i] != '/' {
            continue;
        }
        let left: String = chars[..i]
            .iter()
            .rev()
            .collect::<String>()
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let right: String = chars[i + 1..]
            .iter()
            .collect::<String>()
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let (Ok(a), Ok(b)) = (left.parse(), right.parse()) {
            return Some((a, b));
        }
    }
    None
}

fn section<'a>(text: &'a str, heading: &str) -> &'a str {
    let Some(start) = text.find(heading) else {
        return "";
    };
    let rest = &text[start + heading.len()..];
    match rest.find("\n## ") {
        Some(end) => &rest[..end],
        None => rest,
    }
}

fn check_conformance(root: &Path, problems: &mut Vec<String>) {
    let file = "docs/conformance-history.json";
    let history = json(root, file, problems);
    let Some(runs) = history["runs"].as_array() else {
        problems.push(format!("{file}: missing runs"));
        return;
    };
    let Some(latest) = runs.last() else {
        problems.push(format!("{file}: no recorded runs"));
        return;
    };
    for (i, r) in runs.iter().enumerate() {
        let n = |k: &str| r[k].as_u64().unwrap_or(0);
        if r["passed"].as_u64().is_none() || n("passed") + n("failed") + n("skipped") != n("total")
        {
            problems.push(format!("{file}: run {} has inconsistent counts", i + 1));
        }
    }
    let counts = |r: &Value| {
        (
            r["passed"].as_u64().unwrap_or(0),
            r["total"].as_u64().unwrap_or(0),
        )
    };

    let readme = read(root, "README.md", problems);
    let report = section(&readme, "## Conformance reporting");
    let mut rows = Vec::new();
    for line in report.lines().filter(|l| l.starts_with("| ")) {
        let c = cells(line);
        if c.len() == 3
            && c[0].starts_with(|ch: char| ch.is_ascii_digit())
            && let Some(f) = c.get(2).and_then(|s| fraction(s))
        {
            let failed = c[2]
                .split(',')
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<u64>().ok());
            rows.push((c[0].clone(), f, failed));
        }
    }
    let expected: Vec<_> = runs
        .iter()
        .map(|r| {
            (
                r["date"].as_str().unwrap_or("").to_string(),
                counts(r),
                r["failed"].as_u64(),
            )
        })
        .collect();
    if rows != expected {
        problems.push(format!(
            "README.md: Conformance reporting table does not match the runs in {file}"
        ));
    }

    let (passed, total) = counts(latest);
    let commit = latest["commit"].as_str().unwrap_or("");
    let short: String = commit.chars().take(7).collect();
    let date: String = latest["date"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(10)
        .collect();
    let long_date = english_date(&date);
    let normalized = normalize(report);
    let latest_text = format!(
        "The {long_date} run on main commit {short} is the latest complete run on record: {passed} / {total} passed."
    );
    // Tagged releases are also valid conformance runs; require the commit,
    // date, and result without requiring the word "main".
    if !normalized.contains(&latest_text) {
        let sentence = normalized
            .split("is the latest complete run on record")
            .collect::<Vec<_>>();
        let ok = sentence.len() == 2
            && sentence[0].contains(&long_date)
            && (short.is_empty() || sentence[0].contains(&short))
            && fraction(sentence[1]) == Some((passed, total));
        if !ok {
            problems.push(format!(
                "README.md: latest conformance statement does not match {file}: expected {date}, commit {short}, {passed}/{total}"
            ));
        }
    }

    let roadmap = read(root, "ROADMAP.md", problems);
    let mut roadmap_found = false;
    for line in roadmap.lines() {
        if let Some((_, rest)) = line.split_once("the latest complete run, on ") {
            roadmap_found = true;
            if !rest.starts_with(&date)
                || (!short.is_empty() && !rest.contains(&short))
                || fraction(rest) != Some((passed, total))
            {
                problems.push(format!(
                    "ROADMAP.md: latest conformance result does not match {file}: expected {date}, commit {short}, {passed}/{total}"
                ));
            }
        }
    }
    if !roadmap_found {
        problems
            .push("ROADMAP.md: missing statement \"the latest complete run, on <date>\"".into());
    }

    let doc = read(root, "docs/conformance.md", problems);
    let mut summary = Vec::new();
    for line in doc.lines() {
        if line.starts_with("| Kubernetes Full Cluster E2E,") {
            let c = cells(line);
            summary.push(c.get(2).and_then(|s| fraction(s)));
        }
    }
    let want: Vec<_> = runs.iter().map(|r| Some(counts(r))).collect();
    if summary != want {
        problems.push(format!(
            "docs/conformance.md: full-cluster verification summary does not match {file}"
        ));
    }
    let latest_rows: Vec<&str> = doc
        .lines()
        .filter(|l| {
            l.starts_with("| Kubernetes Full Cluster E2E,") && l.contains("latest complete run")
        })
        .collect();
    if latest_rows.len() != 1
        || !latest_rows[0].contains(&date)
        || fraction(
            cells(latest_rows[0])
                .get(2)
                .map(String::as_str)
                .unwrap_or(""),
        ) != Some((passed, total))
    {
        problems.push(format!(
            "docs/conformance.md: the row marked latest complete run must be {date}, {passed}/{total}"
        ));
    }
}

fn english_date(date: &str) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let p: Vec<&str> = date.split('-').collect();
    if p.len() != 3 {
        return date.to_string();
    }
    match (p[1].parse::<usize>(), p[2].parse::<usize>()) {
        (Ok(m), Ok(d)) if (1..=12).contains(&m) => format!("{d} {} {}", MONTHS[m - 1], p[0]),
        _ => date.to_string(),
    }
}

fn served_kubernetes_version(root: &Path) -> Option<String> {
    let src = fs::read_to_string(root.join("crates/tachyk-compat/src/http_shim.rs")).ok()?;
    let marker = "\"gitVersion\": \"v";
    let start = src.find(marker)? + marker.len();
    let rest = &src[start..];
    let end = rest.find('"')?;
    Some(rest[..end].split('-').next()?.to_string())
}

fn minor(v: &str) -> String {
    v.split('.').take(2).collect::<Vec<_>>().join(".")
}

fn check_kubernetes(root: &Path, problems: &mut Vec<String>) {
    let Some(version) = served_kubernetes_version(root) else {
        problems.push(
            "crates/tachyk-compat/src/http_shim.rs: cannot read the served Kubernetes version"
                .into(),
        );
        return;
    };
    let current = minor(&version);
    let history = json(root, "docs/conformance-history.json", problems);
    let image = history["conformanceImage"].as_str().unwrap_or("");
    if image != format!("registry.k8s.io/conformance:v{version}") {
        problems.push(format!(
            "docs/conformance-history.json: conformance image \"{image}\" does not match served Kubernetes version v{version}"
        ));
    }

    for (file, prefix) in [
        ("README.md", "- Kubernetes "),
        ("docs/api-protocol.md", "- **Kubernetes "),
    ] {
        let text = read(root, file, problems);
        let mut found = false;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix(prefix) {
                let v = version_prefix(rest);
                if v.is_empty() {
                    continue;
                }
                found = true;
                if minor(&v) != current {
                    problems.push(format!(
                        "{file}: documents Kubernetes {v}, but the API serves Kubernetes {version}"
                    ));
                }
            }
        }
        if !found {
            problems.push(format!(
                "{file}: missing Kubernetes version statement starting with \"{prefix}\""
            ));
        }
    }
    for file in ["docs/conformance.md", "docs/security-and-compat.md"] {
        let text = read(root, file, problems);
        let title = text.lines().next().unwrap_or("");
        if let Some((_, rest)) = title.split_once("Kubernetes ") {
            let v = version_prefix(rest);
            if minor(&v) != current {
                problems.push(format!(
                    "{file}: title names Kubernetes {v}, but the API serves Kubernetes {version}"
                ));
            }
        } else {
            problems.push(format!(
                "{file}: title does not name the Kubernetes version"
            ));
        }
    }
}

/// Extracts code snippets: inline code in prose and logical lines in fences.
fn snippets(text: &str) -> Vec<(usize, String, bool)> {
    let mut out = Vec::new();
    let mut fence: Option<char> = None;
    let mut pending = String::new();
    let mut pending_line = 0;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        let marker = if t.starts_with("\u{60}\u{60}\u{60}") {
            Some(TICK)
        } else if t.starts_with("~~~") {
            Some('~')
        } else {
            None
        };
        if let Some(m) = marker {
            if fence.is_none() {
                fence = Some(m);
                continue;
            } else if fence == Some(m) {
                fence = None;
                continue;
            }
        }
        if fence.is_some() {
            if pending.is_empty() {
                pending_line = i + 1;
            }
            let trimmed = line.trim_end();
            if let Some(before) = trimmed.strip_suffix('\u{5c}') {
                pending.push_str(before);
                pending.push(' ');
            } else {
                pending.push_str(trimmed);
                out.push((pending_line, std::mem::take(&mut pending), true));
            }
        } else {
            let parts: Vec<&str> = line.split(TICK).collect();
            for (k, p) in parts.iter().enumerate() {
                if k % 2 == 1 {
                    out.push((i + 1, (*p).to_string(), false));
                }
            }
        }
    }
    if !pending.is_empty() {
        out.push((pending_line, pending, true));
    }
    out
}

fn command_word(s: &str) -> bool {
    !s.is_empty()
        && s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_binary(token: &str) -> bool {
    token == "tachyk" || token.ends_with("/tachyk") || token == "tachyk.exe"
}

/// Finds commands at the beginning of shell segments.
pub(crate) fn check_snippet(
    cli: &Cli,
    file: &str,
    line: usize,
    snippet: &str,
    block: bool,
    problems: &mut Vec<String>,
) {
    // Separate shell segments while preserving alternatives such as a|b.
    let mut segments: Vec<String> = vec![String::new()];
    let chars: Vec<char> = snippet.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let spaced_pipe = c == '|'
            && (i == 0 || chars[i - 1].is_whitespace())
            && chars.get(i + 1).is_none_or(|n| n.is_whitespace());
        if c == ';' || spaced_pipe || (c == '&' && chars.get(i + 1) == Some(&'&')) {
            segments.push(String::new());
            if c == '&' {
                i += 1;
            }
        } else if c == '#' && (i == 0 || chars[i - 1].is_whitespace()) && block {
            break;
        } else {
            segments.last_mut().unwrap().push(c);
        }
        i += 1;
    }

    for seg in segments {
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        let mut start = 0;
        while start < tokens.len() {
            let t = tokens[start];
            if t == "$"
                || t == "sudo"
                || t == "exec"
                || t == "nohup"
                || (!t.starts_with('-')
                    && t.split_once('=').is_some_and(|(k, _)| {
                        !k.is_empty()
                            && k.chars()
                                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    }))
            {
                start += 1;
            } else {
                break;
            }
        }
        if start >= tokens.len() || !is_binary(tokens[start]) {
            continue;
        }
        let args = &tokens[start + 1..];
        if args.is_empty() {
            continue;
        }

        let location = format!("{file}:{line}");
        let mut en = Some("Commands".to_string());
        let mut path = vec!["tachyk".to_string()];
        let mut idx = 0;
        while let Some(current) = en.clone() {
            let Some(&token) = args.get(idx) else {
                break;
            };
            if token.starts_with('-') {
                break;
            }
            let alternatives: Vec<&str> = token.split(['|', '/']).collect();
            let candidates: Vec<&str> = if token.starts_with('[') || token.starts_with('<') {
                break;
            } else {
                alternatives
            };
            if token == "help" {
                break;
            }
            if candidates.len() > 1 && candidates.iter().all(|a| command_word(a)) {
                for a in &candidates {
                    if cli.find(&current, a).is_none() {
                        problems.push(format!(
                            "{location}: unknown command \"{} {a}\"",
                            path.join(" ")
                        ));
                    }
                }
                break;
            }
            if !command_word(token) {
                break;
            }
            match cli.find(&current, token) {
                Some(c) => {
                    path.push(token.to_string());
                    en = c.children.clone();
                    idx += 1;
                }
                None => {
                    // Inline prose occasionally names the product rather than a command.
                    let prose = [
                        "as", "detects", "does", "is", "runs", "supports", "uses", "can", "will",
                        "and", "or",
                    ];
                    if !(idx == 0 && prose.contains(&token)) {
                        problems.push(format!(
                            "{location}: unknown command \"{} {token}\"",
                            path.join(" ")
                        ));
                    }
                    break;
                }
            }
        }

        for token in args {
            if *token == "--" {
                break;
            }
            let trimmed = token.trim_start_matches(['[', '(']);
            if let Some(rest) = trimmed.strip_prefix("--") {
                let flag: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                let flag = flag.trim_end_matches('-');
                if flag.is_empty() || flag.contains('_') {
                    continue;
                }
                // A placeholder such as --<flag> has already produced an empty flag.
                if rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    continue;
                }
                if !cli.flags.contains(flag) {
                    problems.push(format!(
                        "{location}: unknown flag --{flag} in \"{}\"",
                        seg.trim()
                    ));
                }
            }
        }
    }
}

fn check_cli(root: &Path, files: &[PathBuf], problems: &mut Vec<String>) {
    let cli = match Cli::load(root) {
        Ok(c) => c,
        Err(e) => {
            problems.push(e);
            return;
        }
    };
    let reference = read(root, CLI_REFERENCE, problems);
    if reference != cli.render() {
        problems.push(format!(
            "{CLI_REFERENCE}: out of date; run cargo xtask docs-cli"
        ));
    }

    for p in files {
        let file = relative(root, p);
        if file == "CHANGELOG.md" {
            continue;
        }
        let Ok(text) = fs::read_to_string(p) else {
            continue;
        };
        for (line, snippet, block) in snippets(&text) {
            if file == "docs/playground.md" {
                // The playground terminal implements a few commands of its own.
                let mut local = Vec::new();
                check_snippet(&cli, &file, line, &snippet, block, &mut local);
                let playground =
                    fs::read_to_string(root.join("crates/tachyk-cli/src/playground_cli.rs"))
                        .unwrap_or_default();
                let help = playground
                    .split_once("const HELP: &str =")
                    .and_then(|(_, rest)| rest.split_once("help | clear"))
                    .map(|(h, _)| h)
                    .unwrap_or("");
                for problem in local {
                    let allowed = if let Some((_, rest)) =
                        problem.split_once(concat!("unknown command ", "\""))
                    {
                        let cmd = rest.split('"').next().unwrap_or("");
                        let parts: Vec<&str> = cmd.split_whitespace().collect();
                        let word = parts.last().copied().unwrap_or("");
                        let prefix = if parts.len() >= 2 {
                            parts[..2].join(" ")
                        } else {
                            String::new()
                        };
                        help.lines().any(|l| {
                            l.trim_start().starts_with(&prefix)
                                && l.split_whitespace()
                                    .any(|w| w.trim_matches(['[', ']']) == word)
                        })
                    } else if let Some((_, rest)) = problem.split_once("unknown flag ") {
                        let flag = rest.split_whitespace().next().unwrap_or("");
                        help.contains(flag)
                    } else {
                        false
                    };
                    if !allowed {
                        problems.push(problem);
                    }
                }
            } else {
                check_snippet(&cli, &file, line, &snippet, block, problems);
            }
        }
    }

    let readme = read(root, "README.md", problems);
    let listed = format!("({CLI_REFERENCE})");
    if !readme.contains(&listed) {
        problems.push(format!(
            "README.md: must link to the CLI command reference {CLI_REFERENCE}"
        ));
    }

    // Documentation paths referenced from CLI help text and source comments.
    let mut sources = Vec::new();
    crate::cli::rust_files(&root.join("crates/tachyk-cli/src"), &mut sources);
    for p in sources {
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        for (i, line) in text.lines().enumerate() {
            for (pos, _) in line.match_indices("docs/") {
                if pos > 0 {
                    let prev = line[..pos].chars().next_back().unwrap_or(' ');
                    if prev.is_alphanumeric() || prev == '/' || prev == '_' || prev == '-' {
                        continue;
                    }
                }
                let path: String = line[pos..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
                    .collect();
                let path = path.trim_end_matches('.');
                if path.ends_with(".md") && !root.join(path).exists() {
                    problems.push(format!(
                        "{}:{}: references missing {path}",
                        relative(root, &p),
                        i + 1
                    ));
                }
            }
        }
    }
}

fn check_index(root: &Path, problems: &mut Vec<String>) {
    let readme = read(root, "README.md", problems);
    let mut linked = BTreeSet::new();
    for line in readme.lines() {
        for target in crate::docs::link_targets(line) {
            linked.insert(target.split('#').next().unwrap_or("").to_string());
        }
    }
    for p in markdown_files(root) {
        let file = relative(root, &p);
        if file.starts_with("docs/") && !linked.contains(&file) {
            problems.push(format!(
                "README.md: documentation page {file} is not linked from the README"
            ));
        }
    }
    if !root.join(MATRIX).is_file() {
        problems.push(format!("{MATRIX}: file is missing"));
    }
}

pub fn check(root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let files = markdown_files(root);
    check_release(root, &mut problems);
    check_conformance(root, &mut problems);
    check_kubernetes(root, &mut problems);
    check_cli(root, &files, &mut problems);
    check_index(root, &mut problems);
    problems
}

pub fn write_cli(root: &Path) -> bool {
    match Cli::load(root) {
        Ok(cli) => match fs::write(root.join(CLI_REFERENCE), cli.render()) {
            Ok(()) => {
                println!("docs-cli: wrote {CLI_REFERENCE}");
                true
            }
            Err(e) => {
                eprintln!("{CLI_REFERENCE}: {e}");
                false
            }
        },
        Err(e) => {
            eprintln!("{e}");
            false
        }
    }
}

/// Updates the conformance summary in README.md and ROADMAP.md from the
/// recorded history. Existing README table rows are preserved.
pub fn sync_surfaces(root: &std::path::Path) -> Result<(), String> {
    let history = fs::read_to_string(root.join("docs/conformance-history.json"))
        .map_err(|e| e.to_string())?;
    let history: Value = serde_json::from_str(&history).map_err(|e| e.to_string())?;
    let runs = history["runs"]
        .as_array()
        .ok_or("conformance history has no runs")?;
    let Some(latest) = runs.last() else {
        return Ok(());
    };

    let t = TICK;
    let text = |v: &Value, k: &str| v[k].as_str().unwrap_or("").to_string();
    let num = |v: &Value, k: &str| v[k].as_u64().unwrap_or(0);
    let describe = |r: &Value| {
        let mut desc = text(r, "infra").replace('|', "/");
        let commit: String = text(r, "commit").chars().take(7).collect();
        if !commit.is_empty() {
            desc.push_str(&format!(", commit {t}{commit}{t}"));
        }
        let version = text(r, "version");
        if !version.is_empty() {
            desc.push_str(&format!(", {}", version.replace('|', "/")));
        }
        desc
    };

    let readme_path = root.join("README.md");
    let readme = fs::read_to_string(&readme_path).map_err(|e| e.to_string())?;
    let start = readme
        .find("## Conformance reporting")
        .ok_or("README.md: missing Conformance reporting section")?;
    let (before, after) = readme.split_at(start);

    let mut lines: Vec<String> = Vec::new();
    let mut i = 0;
    let source: Vec<&str> = after.lines().collect();
    let mut updated_table = false;
    while i < source.len() {
        if !updated_table && source[i].starts_with("| Date (UTC) |") {
            lines.push(source[i].to_string());
            i += 1;
            if i < source.len() {
                lines.push(source[i].to_string());
                i += 1;
            }
            let mut existing = Vec::new();
            while i < source.len() && source[i].starts_with('|') {
                existing.push(source[i]);
                i += 1;
            }
            for r in runs {
                let date = text(r, "date");
                let (passed, failed, total) = (num(r, "passed"), num(r, "failed"), num(r, "total"));
                let result = format!("**{passed} / {total} passed**, {failed} failed");
                if let Some(row) = existing.iter().find(|row| {
                    let c = cells(row);
                    c.len() == 3 && c[0] == date && c[2] == result
                }) {
                    lines.push((*row).to_string());
                } else {
                    lines.push(format!("| {date} | {} | {result} |", describe(r)));
                }
            }
            updated_table = true;
            continue;
        }
        lines.push(source[i].to_string());
        i += 1;
    }
    if !updated_table {
        return Err("README.md: missing conformance table".into());
    }
    let mut tail = lines.join("\n");
    if after.ends_with('\n') {
        tail.push('\n');
    }

    let mut conformance_current = Vec::new();
    check_conformance(root, &mut conformance_current);
    let readme_latest_stale = conformance_current
        .iter()
        .any(|p| p.contains("README.md: latest conformance statement"));
    if readme_latest_stale {
        let marker = "These results are separate";
        let end = tail
            .find(marker)
            .ok_or("README.md: missing conformance explanation")?;
        let latest_marker = tail
            .find(" is the latest complete run on record")
            .ok_or("README.md: missing latest conformance statement")?;
        let begin = tail[..latest_marker]
            .rfind("\n\n")
            .map(|p| p + 2)
            .unwrap_or(0);
        let date = text(latest, "date");
        let date: String = date.chars().take(10).collect();
        let sentence = format!(
            "The {} run ({}) is the latest complete run on record: {} / {} passed. This result is not CNCF certification. ",
            english_date(&date),
            describe(latest),
            num(latest, "passed"),
            num(latest, "total")
        );
        tail.replace_range(begin..end, &sentence);
    }
    fs::write(&readme_path, format!("{before}{tail}")).map_err(|e| e.to_string())?;

    let roadmap_path = root.join("ROADMAP.md");
    let mut roadmap = fs::read_to_string(&roadmap_path).map_err(|e| e.to_string())?;
    if conformance_current
        .iter()
        .any(|p| p.contains("ROADMAP.md: latest conformance result"))
    {
        let marker = "the latest complete run, on ";
        let begin = roadmap
            .find(marker)
            .ok_or("ROADMAP.md: missing latest conformance statement")?
            + marker.len();
        let suffix = " See [";
        let end_marker = "Pass ";
        let rest = &roadmap[begin..];
        let end = rest
            .find(&format!(". {end_marker}"))
            .or_else(|| rest.find(suffix))
            .ok_or("ROADMAP.md: cannot locate the end of the conformance statement")?
            + begin;
        let date: String = text(latest, "date").chars().take(10).collect();
        let replacement = format!(
            "{date} ({}), passed {}/{}. This result is not CNCF certification.",
            describe(latest),
            num(latest, "passed"),
            num(latest, "total")
        );
        // The original following text starts with ". Pass ..."; keep a single period.
        if roadmap[end..].starts_with(". ") {
            roadmap.replace_range(begin..end + 1, &replacement);
        } else {
            roadmap.replace_range(begin..end, &replacement);
        }
        fs::write(&roadmap_path, roadmap).map_err(|e| e.to_string())?;
    }
    Ok(())
}
