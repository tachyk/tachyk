//! Pull request change classification for the docs-only CI fast path.

use std::path::Path;
use std::process::Command;

/// Returns true when `path` is documentation or a static asset.
pub fn is_docs_path(path: &str) -> bool {
    let path = path.trim();
    if path.is_empty() {
        return false;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    path.ends_with(".md")
        || path.starts_with("docs/")
        || path.starts_with("assets/")
        || name.starts_with("LICENSE")
        || name == "NOTICE"
}

/// Returns true when the list is non-empty and every path is documentation.
pub fn docs_only(files: &[String]) -> bool {
    let files: Vec<&String> = files.iter().filter(|f| !f.trim().is_empty()).collect();
    !files.is_empty() && files.iter().all(|f| is_docs_path(f))
}

fn git_lines(root: &Path, args: &[&str]) -> Option<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

fn have_commit(root: &Path, sha: &str) -> bool {
    git_lines(root, &["cat-file", "-e", &format!("{sha}^{{commit}}")]).is_some()
}

/// Files changed between the merge base of `base` and `head`, listing both
/// sides of renames. Returns `None` when the diff cannot be computed.
pub fn changed_files(root: &Path, base: &str, head: &str) -> Option<Vec<String>> {
    for sha in [base, head] {
        if !have_commit(root, sha) {
            let _ = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["fetch", "--no-tags", "origin", sha])
                .output();
        }
    }
    if !have_commit(root, base) || !have_commit(root, head) {
        return None;
    }
    let range = format!("{base}...{head}");
    git_lines(root, &["diff", "--name-only", "--no-renames", &range])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn docs_paths() {
        for p in [
            "README.md",
            "docs/raft-ha.md",
            "docs/diagram.png",
            "assets/logo.png",
            "LICENSE",
            "LICENSE-ENTERPRISE.md",
            "NOTICE",
        ] {
            assert!(is_docs_path(p), "{p}");
        }
        for p in [
            "crates/tachyk-wal/src/lib.rs",
            "Cargo.toml",
            ".github/workflows/ci.yml",
            "xtask/src/main.rs",
            "install.sh",
        ] {
            assert!(!is_docs_path(p), "{p}");
        }
    }

    #[test]
    fn docs_only_requires_only_docs() {
        assert!(docs_only(&v(&[
            "README.md",
            "docs/networking.md",
            "assets/a.gif"
        ])));
        assert!(!docs_only(&v(&[
            "README.md",
            "crates/tachyk-cli/src/main.rs"
        ])));
        assert!(!docs_only(&v(&[])));
        assert!(!docs_only(&v(&["", " "])));
    }
}
