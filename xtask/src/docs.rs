//! Documentation drift gate.
//!
//! Verifies that:
//! - every workspace crate under `crates/` is listed in `README.md`,
//! - every local Markdown link in `README.md`, `CONTRIBUTING.md`,
//!   `SECURITY.md`, and `docs/*.md` points to an existing file,
//! - every internal `#anchor` resolves to a heading in the target file,
//! - `CHANGELOG.md` has an `## [Unreleased]` section and a section for the
//!   current workspace version from `Cargo.toml`.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

const LINK_SOURCES: [&str; 3] = ["README.md", "CONTRIBUTING.md", "SECURITY.md"];

/// Runs the documentation checks and returns every problem found.
pub fn check(root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    check_crates_listed(root, &mut problems);
    check_changelog(root, &mut problems);
    let fragments = match crate::changelog::load(root) {
        Ok(fragments) => fragments,
        Err(e) => {
            problems.push(e);
            Vec::new()
        }
    };

    let mut files: Vec<PathBuf> = LINK_SOURCES.iter().map(|f| root.join(f)).collect();
    if let Ok(entries) = fs::read_dir(root.join("docs")) {
        let mut docs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "md"))
            .collect();
        docs.sort();
        files.extend(docs);
    }
    let mut anchors: HashMap<PathBuf, BTreeSet<String>> = HashMap::new();
    for fragment in fragments {
        check_links_from(
            root,
            &root.join("changelog.d").join(&fragment.name),
            root,
            &mut anchors,
            &mut problems,
        );
    }
    let mut known: BTreeSet<PathBuf> = files.iter().cloned().collect();
    for extra in crate::drift::markdown_files(root) {
        if known.insert(extra.clone()) {
            files.push(extra);
        }
    }
    for file in files {
        if !file.is_file() {
            problems.push(format!("{}: file is missing", rel(root, &file)));
            continue;
        }
        check_links(root, &file, &mut anchors, &mut problems);
    }
    problems
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn check_crates_listed(root: &Path, problems: &mut Vec<String>) {
    let readme = fs::read_to_string(root.join("README.md")).unwrap_or_default();
    let Ok(entries) = fs::read_dir(root.join("crates")) else {
        problems.push("crates/: directory is missing".into());
        return;
    };
    let mut crates: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().join("Cargo.toml").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    crates.sort();
    for name in crates {
        if !readme.contains(&format!("`{name}`")) && !readme.contains(&format!("crates/{name}")) {
            problems.push(format!("README.md: workspace crate `{name}` is not listed"));
        }
    }
}

fn workspace_version(manifest: &str) -> Option<String> {
    let mut in_section = false;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_section = t == "[workspace.package]";
            continue;
        }
        if in_section && let Some(rest) = t.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                return Some(rest.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}

fn check_changelog(root: &Path, problems: &mut Vec<String>) {
    let Ok(changelog) = fs::read_to_string(root.join("CHANGELOG.md")) else {
        problems.push("CHANGELOG.md: file is missing".into());
        return;
    };
    if !changelog.lines().any(|l| l.trim() == "## [Unreleased]") {
        problems.push("CHANGELOG.md: missing `## [Unreleased]` section".into());
    }
    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap_or_default();
    let Some(version) = workspace_version(&manifest) else {
        problems.push("Cargo.toml: no `[workspace.package]` version found".into());
        return;
    };
    let released = changelog
        .lines()
        .any(|l| l.trim_start().starts_with(&format!("## [{version}]")));
    let unreleased_mentions = changelog.contains(&version);
    if !released && !unreleased_mentions {
        problems.push(format!(
            "CHANGELOG.md: no section for workspace version {version} (Cargo.toml) and version not mentioned"
        ));
    }
}

/// Markdown lines outside fenced code blocks.
fn prose_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut fence: Option<char> = None;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        let marker = if t.starts_with("```") {
            Some('`')
        } else if t.starts_with("~~~") {
            Some('~')
        } else {
            None
        };
        if let Some(m) = marker {
            match fence {
                None => fence = Some(m),
                Some(f) if f == m => fence = None,
                _ => {}
            }
            continue;
        }
        if fence.is_none() {
            out.push((i + 1, strip_inline_code(line)));
        }
    }
    out
}

fn strip_inline_code(line: &str) -> String {
    let mut out = String::new();
    let mut in_code = false;
    for c in line.chars() {
        if c == '`' {
            in_code = !in_code;
        } else if !in_code {
            out.push(c);
        }
    }
    out
}

/// Extracts inline link targets `](target)` from a line.
pub fn link_targets(line: &str) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < chars.len() {
        if chars[i] == ']' && chars[i + 1] == '(' && (i == 0 || chars[i - 1] != '\\') {
            let mut j = i + 2;
            let mut depth = 1;
            let mut target = String::new();
            let angled = chars.get(j) == Some(&'<');
            if angled {
                j += 1;
                while j < chars.len() && chars[j] != '>' {
                    target.push(chars[j]);
                    j += 1;
                }
            } else {
                while j < chars.len() {
                    let c = chars[j];
                    if c == '(' {
                        depth += 1;
                    } else if c == ')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    } else if c.is_whitespace() && depth == 1 {
                        break;
                    }
                    target.push(c);
                    j += 1;
                }
            }
            out.push(target);
            i = j;
        }
        i += 1;
    }
    out
}

/// GitHub-style heading slug.
pub fn slug(heading: &str) -> String {
    let text = strip_inline_code_keep(heading);
    let mut s = String::new();
    for c in text.trim().to_lowercase().chars() {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            s.push(c);
        } else if c == ' ' {
            s.push('-');
        }
    }
    s
}

fn strip_inline_code_keep(s: &str) -> String {
    // Drop Markdown emphasis and code markers, keep link text of `[text](url)`.
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '[' {
            i += 1;
            continue;
        }
        if c == ']' && chars.get(i + 1) == Some(&'(') {
            while i < chars.len() && chars[i] != ')' {
                i += 1;
            }
            i += 1;
            continue;
        }
        if c == '`' || c == '*' || c == ']' {
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn anchors_of(path: &Path) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let Ok(text) = fs::read_to_string(path) else {
        return set;
    };
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (_, line) in prose_lines(&text) {
        let t = line.trim_start();
        if t.starts_with('#') {
            let heading = t
                .trim_start_matches('#')
                .trim()
                .trim_end_matches('#')
                .trim();
            let base = slug(heading);
            let n = seen.entry(base.clone()).or_insert(0);
            if *n == 0 {
                set.insert(base.clone());
            } else {
                set.insert(format!("{base}-{n}"));
            }
            *n += 1;
        }
        // Explicit HTML anchors.
        for key in ["id=\"", "name=\""] {
            let mut rest = line.as_str();
            while let Some(at) = rest.find(key) {
                rest = &rest[at + key.len()..];
                if let Some(end) = rest.find('"') {
                    set.insert(rest[..end].to_string());
                }
            }
        }
    }
    set
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn check_links(
    root: &Path,
    file: &Path,
    anchors: &mut HashMap<PathBuf, BTreeSet<String>>,
    problems: &mut Vec<String>,
) {
    check_links_from(root, file, file.parent().unwrap_or(root), anchors, problems);
}

fn check_links_from(
    root: &Path,
    file: &Path,
    base: &Path,
    anchors: &mut HashMap<PathBuf, BTreeSet<String>>,
    problems: &mut Vec<String>,
) {
    let text = fs::read_to_string(file).unwrap_or_default();
    let dir = base.to_path_buf();
    for (lineno, line) in prose_lines(&text) {
        for target in link_targets(&line) {
            let lower = target.to_ascii_lowercase();
            if lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("mailto:")
                || lower.starts_with("oci://")
                || target.starts_with("//")
            {
                continue;
            }
            let (path_part, anchor) = match target.split_once('#') {
                Some((p, a)) => (p, Some(a.to_string())),
                None => (target.as_str(), None),
            };
            let path_part = percent_decode(path_part);
            let resolved = if path_part.is_empty() {
                file.to_path_buf()
            } else if let Some(abs) = path_part.strip_prefix('/') {
                normalize(&root.join(abs))
            } else {
                normalize(&dir.join(&path_part))
            };
            let location = format!("{}:{}", rel(root, file), lineno);
            if !resolved.exists() {
                problems.push(format!(
                    "{location}: link `{target}` points to missing `{}`",
                    rel(root, &resolved)
                ));
                continue;
            }
            if let Some(anchor) = anchor
                && resolved.extension().is_some_and(|e| e == "md")
            {
                let set = anchors
                    .entry(resolved.clone())
                    .or_insert_with(|| anchors_of(&resolved));
                let anchor = percent_decode(&anchor).to_lowercase();
                if !set.contains(&anchor) {
                    problems.push(format!(
                        "{location}: anchor `#{anchor}` not found in `{}`",
                        rel(root, &resolved)
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_link_targets() {
        assert_eq!(
            link_targets("see [a](docs/a.md) and ![i](assets/x.png)"),
            vec!["docs/a.md", "assets/x.png"]
        );
        assert_eq!(link_targets("[t](path.md \"title\")"), vec!["path.md"]);
        assert_eq!(link_targets("[t](<a b.md>)"), vec!["a b.md"]);
    }

    #[test]
    fn github_slugs() {
        assert_eq!(slug("Quickstart"), "quickstart");
        assert_eq!(slug("3-node HA"), "3-node-ha");
        assert_eq!(
            slug("Node agent cold start (second run, `crun 1.14.1`)"),
            "node-agent-cold-start-second-run-crun-1141"
        );
    }

    #[test]
    fn reads_workspace_version() {
        let m = "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.3.0\"\n";
        assert_eq!(workspace_version(m).as_deref(), Some("0.3.0"));
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("xtask-docs-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("docs")).unwrap();
            fs::create_dir_all(dir.join("crates/tachyk-wal")).unwrap();
            fs::write(dir.join("crates/tachyk-wal/Cargo.toml"), "").unwrap();
            fs::write(
                dir.join("Cargo.toml"),
                "[workspace.package]\nversion = \"0.3.0\"\n",
            )
            .unwrap();
            fs::write(
                dir.join("CHANGELOG.md"),
                "# Changelog\n\n## [Unreleased]\n\n## [0.3.0] - 2026-12-23\n",
            )
            .unwrap();
            fs::write(
                dir.join("README.md"),
                "# tachyk\n\n`tachyk-wal`\n\n## Quickstart\n\n[s](docs/a.md#details) [q](#quickstart)\n",
            )
            .unwrap();
            fs::write(dir.join("CONTRIBUTING.md"), "[s](SECURITY.md)\n").unwrap();
            fs::write(dir.join("SECURITY.md"), "ok\n").unwrap();
            fs::write(
                dir.join("docs/a.md"),
                "# A\n\n## Details\n\n[r](../README.md)\n",
            )
            .unwrap();
            Fixture(dir)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn clean_fixture_passes() {
        let f = Fixture::new("clean");
        assert_eq!(check(&f.0), Vec::<String>::new());
    }

    #[test]
    fn detects_missing_file_anchor_crate_and_changelog_drift() {
        let f = Fixture::new("drift");
        fs::write(
            f.0.join("docs/a.md"),
            "# A\n\n## Other\n\n[x](missing.md)\n",
        )
        .unwrap();
        fs::create_dir_all(f.0.join("crates/tachyk-net")).unwrap();
        fs::write(f.0.join("crates/tachyk-net/Cargo.toml"), "").unwrap();
        fs::write(f.0.join("CHANGELOG.md"), "# Changelog\n\n## [0.3.0]\n").unwrap();
        let problems = check(&f.0);
        let all = problems.join("\n");
        assert!(all.contains("missing `docs/missing.md`"), "{all}");
        assert!(all.contains("anchor `#details`"), "{all}");
        assert!(all.contains("`tachyk-net` is not listed"), "{all}");
        assert!(all.contains("missing `## [Unreleased]`"), "{all}");
    }

    #[test]
    fn detects_version_mismatch() {
        let f = Fixture::new("version");
        fs::write(
            f.0.join("Cargo.toml"),
            "[workspace.package]\nversion = \"0.9.0\"\n",
        )
        .unwrap();
        let all = check(&f.0).join("\n");
        assert!(all.contains("workspace version 0.9.0"), "{all}");
    }

    #[test]
    fn ignores_links_in_code_blocks() {
        let f = Fixture::new("code");
        fs::write(
            f.0.join("docs/a.md"),
            "# A\n\n## Details\n\n```md\n[x](nope.md)\n```\n",
        )
        .unwrap();
        assert_eq!(check(&f.0), Vec::<String>::new());
    }
}
