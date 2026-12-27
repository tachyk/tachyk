//! `cargo xtask`: repository maintenance tasks written in Rust.
//!
//! Commands:
//! - `cargo xtask check`: fmt, clippy, tests, hygiene, and docs-check.
//! - `cargo xtask hygiene [dir]`: scan for terms that must not ship.
//! - `cargo xtask docs-check`: documentation drift gate.
//! - `cargo xtask ci-scope`: classify a pull request for the CI fast path.

mod changes;
mod docs;
mod hygiene;

use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = "usage: cargo xtask <check|hygiene [dir]|docs-check|ci-scope>";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn run_hygiene(dir: &Path) -> bool {
    match hygiene::check(dir) {
        Ok(report) => {
            for m in &report.messages {
                println!("{m}");
            }
            println!("hygiene: {} hit(s) in {}", report.hits, dir.display());
            report.hits == 0
        }
        Err(e) => {
            eprintln!("hygiene: {e}");
            false
        }
    }
}

fn run_docs_check(root: &Path) -> bool {
    let problems = docs::check(root);
    for p in &problems {
        println!("docs-check: {p}");
    }
    println!("docs-check: {} problem(s)", problems.len());
    problems.is_empty()
}

fn cargo(root: &Path, args: &[&str]) -> bool {
    println!("$ cargo {}", args.join(" "));
    Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args(args)
        .current_dir(root)
        .status()
        .is_ok_and(|s| s.success())
}

fn run_check(root: &Path) -> bool {
    let mut ok = true;
    ok &= cargo(root, &["fmt", "--all", "--", "--check"]);
    ok &= cargo(
        root,
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    );
    ok &= cargo(root, &["test", "--workspace", "--locked"]);
    ok &= run_hygiene(root);
    ok &= run_docs_check(root);
    println!("check: {}", if ok { "passed" } else { "FAILED" });
    ok
}

/// Decides whether CI runs the full Rust suite. Writes `run_rust=<bool>` to
/// `GITHUB_OUTPUT` when that variable is set. Any uncertainty selects the
/// full suite.
fn run_ci_scope(root: &Path) -> bool {
    let event = env::var("EVENT_NAME").unwrap_or_default();
    let base = env::var("BASE_SHA").unwrap_or_default();
    let head = env::var("HEAD_SHA").unwrap_or_default();
    let mut run_rust = true;
    if event == "pull_request" && !base.is_empty() && !head.is_empty() {
        match changes::changed_files(root, &base, &head) {
            Some(files) => {
                println!("Changed files:");
                if files.is_empty() {
                    println!("(none detected, running Rust checks)");
                }
                for f in &files {
                    println!("{f}");
                }
                if changes::docs_only(&files) {
                    run_rust = false;
                }
            }
            None => println!("Could not diff {base}...{head}; running Rust checks."),
        }
    } else {
        println!(
            "Event `{event}` is not a pull request with base and head commits; running Rust checks."
        );
    }
    if run_rust {
        println!("Running the full Rust suite.");
    } else {
        println!("Docs-only pull request: running hygiene and docs-check only.");
    }
    if let Some(path) = env::var_os("GITHUB_OUTPUT") {
        let written = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| writeln!(f, "run_rust={run_rust}"));
        if let Err(e) = written {
            eprintln!("ci-scope: cannot write GITHUB_OUTPUT: {e}");
            return false;
        }
    }
    true
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let root = workspace_root();
    let ok = match args.first().map(String::as_str) {
        Some("check") => run_check(&root),
        Some("hygiene") => {
            let dir = args
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| root.clone());
            run_hygiene(&dir)
        }
        Some("docs-check") => run_docs_check(&root),
        Some("ci-scope") => run_ci_scope(&root),
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            true
        }
        _ => {
            eprintln!("{USAGE}");
            false
        }
    };
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
