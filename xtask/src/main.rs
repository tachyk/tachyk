//! `cargo xtask`: repository maintenance tasks written in Rust.
//!
//! Commands:
//! - `cargo xtask check`: fmt, clippy, tests, hygiene, and docs-check.
//! - `cargo xtask hygiene [dir]`: scan for terms that must not ship.
//! - `cargo xtask docs-check`: documentation drift gate.
//! - `cargo xtask docs-cli`: regenerate the CLI command reference in `docs/cli.md`.
//! - `cargo xtask changelog [--check | [--preview] [--release <version>]]`:
//!   collect changelog.d fragments into CHANGELOG.md.
//! - `cargo xtask dco --range <base>..<head> [--allow-dependabot]`:
//!   verify pull request commits carry matching DCO sign-offs.
//! - `cargo xtask ci-scope`: classify a pull request for the CI fast path.
//! - `cargo xtask api-auth-check [--base-url <url>] [--token-file <path>]`:
//!   verify a live `tachyk serve` rejects unauthenticated Kubernetes API requests.
//! - `cargo xtask helm-matrix [--report <path>] [--chart <name>]`:
//!   run the Top-20 Helm compatibility matrix against ephemeral `tachyk dev` servers.
//! - `cargo xtask scan-report <kubescape|kube-bench> <report.json>`:
//!   gate Kubescape and kube-bench JSON reports.
//! - `cargo xtask dashboards-check`: validate `dashboards/*.json` and verify
//!   that every referenced `tachyk_*` metric is declared in `crates/`.
//! - `cargo xtask render-packages --version <v> --checksums <file>`:
//!   update Homebrew, Nix, Debian, and RPM metadata from `SHA256SUMS`.
//! - `cargo xtask conformance-report`: record a hydrophone JUnit result in
//!   `docs/conformance-history.json` and `docs/conformance.md`.
//! - `cargo xtask conformance-lab`: temporary cloud cluster for scheduled
//!   conformance runs.
//! - `cargo xtask packages-check`: validate packaging files and the installer.

mod apiauth;
mod changelog;
mod changes;
mod cli;
mod conformance;
mod cve_check;
mod dashboards;
mod dco;
mod dev_metrics;
mod docs;
mod drift;
mod helm_matrix;
mod hygiene;
mod packages;
mod rekor_monitor;
mod scanreport;
mod security_tests;
mod terraform;

use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = "usage: cargo xtask <check|dco|hygiene [dir]|docs-check|docs-cli|changelog|ci-scope|api-auth-check|security-tests|helm-matrix|terraform-manifest|dashboards-check|render-packages|packages-check|rekor-monitor|conformance-report|conformance-lab|upstream-cve-check|k8s-cve-check>";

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
    let mut problems = docs::check(root);
    problems.extend(drift::check(root));
    problems.extend(crate::terraform::check(root));
    if !conformance::run(root, &["--check".to_string()]) {
        problems.push("docs/conformance.md: generated conformance history is out of date".into());
    }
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
    let mut ok = changelog::check(root);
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
    ok &= dashboards::check(root);
    ok &= packages::check(root);
    ok &= conformance::run(root, &["--check".to_string()]);
    ok &= cve_check::run(root, &["--offline".to_string()]);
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

fn run_terraform_manifest_check(root: &Path) -> bool {
    let problems = terraform::check(root);
    for p in &problems {
        eprintln!("terraform-manifest: {p}");
    }
    if problems.is_empty() {
        println!("terraform-manifest: ok (0 drift)");
        true
    } else {
        eprintln!("terraform-manifest: {} problem(s)", problems.len());
        false
    }
}

fn run_terraform_manifest(root: &Path, args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        Some("--check") => run_terraform_manifest_check(root),
        Some("--out") => {
            let Some(out_path) = args.get(1) else {
                eprintln!("terraform-manifest: --out requires a file path");
                return false;
            };
            match terraform::generate(root) {
                Ok(json) => {
                    let target = if Path::new(out_path).is_absolute() {
                        PathBuf::from(out_path)
                    } else {
                        root.join(out_path)
                    };
                    match std::fs::write(&target, json) {
                        Ok(()) => {
                            println!("terraform-manifest: wrote {}", target.display());
                            true
                        }
                        Err(e) => {
                            eprintln!("terraform-manifest: cannot write {}: {e}", target.display());
                            false
                        }
                    }
                }
                Err(e) => {
                    eprintln!("terraform-manifest: {e}");
                    false
                }
            }
        }
        None => match terraform::generate(root) {
            Ok(json) => {
                print!("{json}");
                true
            }
            Err(e) => {
                eprintln!("terraform-manifest: {e}");
                false
            }
        },
        Some(other) => {
            eprintln!(
                "terraform-manifest: unknown option `{other}` (expected --check or --out <path>)"
            );
            false
        }
    }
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
        Some("docs-cli") => drift::write_cli(&root),
        Some("changelog") => changelog::run(&root, &args[1..]),
        Some("ci-scope") => run_ci_scope(&root),
        Some("dco") => dco::run(&root, &args[1..]),
        Some("dev-metrics") => dev_metrics::run(&root, &args[1..]),
        Some("terraform-manifest") => run_terraform_manifest(&root, &args[1..]),
        Some("conformance-report") => conformance::run(&root, &args[1..]),
        Some("conformance-lab") => conformance::run_lab(&root, &args[1..]),
        Some("dashboards-check") => dashboards::check(&root),
        Some("packages-check") => packages::check(&root),
        Some("rekor-monitor") => rekor_monitor::run(&args[1..]),
        Some("render-packages") => packages::render_packages(&root, &args[1..]),
        Some("api-auth-check") => apiauth::check(&args[1..]),
        Some("security-tests") => security_tests::run(&root, &args[1..]),
        Some("upstream-cve-check") => cve_check::run(&root, &args[1..]),
        Some("k8s-cve-check") => {
            let mut forwarded = vec!["--upstream".to_string(), "kubernetes".to_string()];
            forwarded.extend_from_slice(&args[1..]);
            cve_check::run(&root, &forwarded)
        }
        Some("helm-matrix") => helm_matrix::run_matrix(&root, &args[1..]),
        Some("scan-report") => match (args.get(1).map(String::as_str), args.get(2)) {
            (Some("kubescape"), Some(path)) => scanreport::kubescape(path),
            (Some("kube-bench"), Some(path)) => scanreport::kube_bench(path),
            _ => {
                eprintln!("usage: cargo xtask scan-report <kubescape|kube-bench> <report.json>");
                false
            }
        },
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
