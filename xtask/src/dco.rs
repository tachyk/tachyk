//! Developer Certificate of Origin check for pull request commits.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const USAGE: &str = "usage: cargo xtask dco --range <base>..<head> [--allow-dependabot]";

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| format!("could not run git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn resolve(root: &Path, rev: &str) -> Result<String, String> {
    if rev.is_empty() || rev.starts_with('-') {
        return Err(format!("invalid revision `{rev}`; {USAGE}"));
    }
    git(
        root,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{rev}^{{commit}}"),
        ],
    )
    .map(|s| s.trim().to_owned())
}

fn trailers(root: &Path, message: &str) -> Result<String, String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["interpret-trailers", "--parse"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run git: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("could not open git input")?;
    // Write concurrently so large commit messages cannot fill the output pipe.
    let input = message.as_bytes().to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child
        .wait_with_output()
        .map_err(|e| format!("could not read git output: {e}"))?;
    let written = writer
        .join()
        .map_err(|_| "could not write commit message to git".to_owned())?;
    if !out.status.success() {
        return Err(format!(
            "git interpret-trailers failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    written.map_err(|e| format!("could not write commit message to git: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn is_dependabot(name: &str, email: &str) -> bool {
    name == "dependabot[bot]" && email == "49699333+dependabot[bot]@users.noreply.github.com"
}

fn matches_author(trailers: &str, name: &str, email: &str) -> bool {
    let expected = format!("{name} <{email}>");
    trailers.lines().any(|line| {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        let value = value.trim();
        key.eq_ignore_ascii_case("Signed-off-by")
            && (value == expected
                || (is_dependabot(name, email) && value == "dependabot[bot] <support@github.com>"))
    })
}

/// A clean merge introduces no content of its own. GitHub creates such merges
/// without sign-offs when updating a pull request branch.
fn clean_merge(root: &Path, commit: &str, parents: &[&str]) -> bool {
    if parents.len() != 2 {
        return false;
    }
    let Ok(tree) = git(root, &["rev-parse", &format!("{commit}^{{tree}}")]) else {
        return false;
    };
    match git(
        root,
        &["merge-tree", "--write-tree", parents[0], parents[1]],
    ) {
        Ok(merged) => merged.lines().next() == Some(tree.trim()),
        Err(_) => false,
    }
}

#[derive(Debug, Default)]
struct Report {
    checked: usize,
    skipped: usize,
    failures: Vec<String>,
}

fn check(root: &Path, range: &str, allow_dependabot: bool) -> Result<Report, String> {
    let Some((base, head)) = range.split_once("..") else {
        return Err(format!("expected <base>..<head>; {USAGE}"));
    };
    if head.starts_with('.') || head.contains("..") {
        return Err(format!("expected <base>..<head>; {USAGE}"));
    }
    let base = resolve(root, base)?;
    let head = resolve(root, head)?;
    let commits = git(root, &["rev-list", "--reverse", &format!("{base}..{head}")])?;
    let mut report = Report::default();
    for commit in commits.lines() {
        let data = git(
            root,
            &[
                "show",
                "-s",
                "--no-show-signature",
                "--format=%P%x00%an%x00%ae%x00%B",
                commit,
            ],
        )?;
        let parts: Vec<&str> = data.splitn(4, '\0').collect();
        if parts.len() != 4 {
            return Err(format!("could not read commit {commit}"));
        }
        let parents: Vec<&str> = parts[0].split_whitespace().collect();
        let (name, email, message) = (parts[1], parts[2], parts[3]);
        if matches_author(&trailers(root, message)?, name, email) {
            report.checked += 1;
            continue;
        }
        if (allow_dependabot && is_dependabot(name, email)) || clean_merge(root, commit, &parents) {
            report.skipped += 1;
            println!("dco: skipped {commit} (automated dependency update or clean merge)");
            continue;
        }
        report.checked += 1;
        let subject = message.lines().next().unwrap_or("");
        report.failures.push(format!(
            "{commit} ({subject}): missing `Signed-off-by: {name} <{email}>`"
        ));
    }
    Ok(report)
}

pub fn run(root: &Path, args: &[String]) -> bool {
    let mut range = None;
    let mut allow_dependabot = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--range" if i + 1 < args.len() && range.is_none() => {
                range = Some(args[i + 1].as_str());
                i += 1;
            }
            arg if arg.starts_with("--range=") && range.is_none() => {
                range = Some(&arg["--range=".len()..]);
            }
            "--allow-dependabot" => allow_dependabot = true,
            _ => {
                eprintln!("{USAGE}");
                return false;
            }
        }
        i += 1;
    }
    let Some(range) = range else {
        eprintln!("{USAGE}");
        return false;
    };
    match check(root, range, allow_dependabot) {
        Ok(report) => {
            for failure in &report.failures {
                eprintln!("dco: {failure}");
            }
            if !report.failures.is_empty() {
                eprintln!(
                    "dco: {} commit(s) without a matching sign-off; see CONTRIBUTING.md#developer-certificate-of-origin",
                    report.failures.len()
                );
                return false;
            }
            println!(
                "dco: {} commit(s) signed off, {} exempt",
                report.checked, report.skipped
            );
            true
        }
        Err(e) => {
            eprintln!("dco: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct Repo(PathBuf);

    impl Repo {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "tachyk-dco-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            let repo = Repo(path);
            repo.git(&["init", "-q"]);
            repo.git(&["config", "user.name", "Test Author"]);
            repo.git(&["config", "user.email", "author@example.com"]);
            repo.git(&["config", "commit.gpgsign", "false"]);
            repo.git(&["config", "core.hooksPath", "/dev/null"]);
            repo
        }

        fn git(&self, args: &[&str]) -> String {
            git(&self.0, args).unwrap().trim().to_owned()
        }

        fn commit(&self, message: &str, sign: bool) -> String {
            let mut args = vec!["commit", "-q", "--allow-empty", "-m", message];
            if sign {
                args.push("-s");
            }
            self.git(&args);
            self.git(&["rev-parse", "HEAD"])
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn checks_only_commits_in_the_requested_range() {
        let r = Repo::new();
        let base = r.commit("Historical unsigned commit", false);
        r.commit("Signed change", true);
        let report = check(&r.0, &format!("{base}..HEAD"), false).unwrap();
        assert_eq!(report.checked, 1);
        assert!(report.failures.is_empty());

        let unsigned = r.commit("Unsigned change", false);
        let report = check(&r.0, &format!("{base}..HEAD"), false).unwrap();
        assert_eq!(report.checked, 2);
        assert_eq!(report.failures.len(), 1);
        assert!(report.failures[0].contains(&unsigned));
    }

    #[test]
    fn requires_a_final_trailer_matching_the_author() {
        let r = Repo::new();
        r.commit("Base", false);
        let cases = [
            (
                "Matching\n\nSigned-off-by: Other Author <other@example.com>\nSigned-off-by: Test Author <author@example.com>",
                true,
            ),
            (
                "Different email\n\nSigned-off-by: Test Author <other@example.com>",
                false,
            ),
            (
                "Different name\n\nSigned-off-by: Other Author <author@example.com>",
                false,
            ),
            (
                "Body only\n\nSigned-off-by: Test Author <author@example.com>\n\nFurther text follows.",
                false,
            ),
            (
                "Different trailer\n\nCo-authored-by: Test Author <author@example.com>",
                false,
            ),
        ];
        for (message, valid) in cases {
            let commit = r.commit(message, false);
            let report = check(&r.0, &format!("{commit}^..{commit}"), false).unwrap();
            assert_eq!(report.failures.is_empty(), valid, "{message}");
        }
    }

    #[test]
    fn merges_are_exempt_only_when_they_add_no_changes() {
        let r = Repo::new();
        let base = r.commit("Base", false);
        r.git(&["checkout", "-q", "-b", "side"]);
        fs::write(r.0.join("side"), "side").unwrap();
        r.git(&["add", "side"]);
        r.commit("Side change", true);
        r.git(&["checkout", "-q", "-b", "other", &base]);
        fs::write(r.0.join("other"), "other").unwrap();
        r.git(&["add", "other"]);
        r.commit("Other change", true);
        r.git(&["merge", "-q", "--no-ff", "--no-edit", "side"]);
        let report = check(&r.0, &format!("{base}..HEAD"), false).unwrap();
        assert_eq!(report.skipped, 1);
        assert!(report.failures.is_empty());

        fs::write(r.0.join("extra"), "extra").unwrap();
        r.git(&["add", "extra"]);
        r.git(&["commit", "-q", "--amend", "--no-edit"]);
        let report = check(&r.0, &format!("{base}..HEAD"), false).unwrap();
        assert_eq!(report.failures.len(), 1);

        r.git(&["commit", "-q", "--amend", "--no-edit", "-s"]);
        let report = check(&r.0, &format!("{base}..HEAD"), false).unwrap();
        assert!(report.failures.is_empty());
    }

    #[test]
    fn dependabot_exemption_is_explicit_and_limited() {
        let r = Repo::new();
        let base = r.commit("Base", false);
        r.git(&[
            "commit",
            "-q",
            "--allow-empty",
            "--author",
            "dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
            "-m",
            "Update dependency",
        ]);
        let range = format!("{base}..HEAD");
        assert_eq!(check(&r.0, &range, false).unwrap().failures.len(), 1);
        assert_eq!(check(&r.0, &range, true).unwrap().skipped, 1);
        r.commit("Unsigned human change", false);
        assert_eq!(check(&r.0, &range, true).unwrap().failures.len(), 1);

        assert!(matches_author(
            "Signed-off-by: dependabot[bot] <support@github.com>\n",
            "dependabot[bot]",
            "49699333+dependabot[bot]@users.noreply.github.com"
        ));
        assert!(!matches_author(
            "Signed-off-by: dependabot[bot] <support@github.com>\n",
            "Test Author",
            "author@example.com"
        ));
    }

    #[test]
    fn rejects_invalid_ranges() {
        let r = Repo::new();
        r.commit("Base", true);
        for range in [
            "",
            "HEAD",
            "..HEAD",
            "HEAD..",
            "HEAD...HEAD",
            "--all..HEAD",
            "missing..HEAD",
        ] {
            assert!(check(&r.0, range, false).is_err(), "{range}");
        }
        assert!(!run(&r.0, &[]));
        assert!(run(&r.0, &["--range".into(), "HEAD..HEAD".into()]));
    }
}
