use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn workflow(name: &str) -> Value {
    let path = root().join(".github/workflows").join(name);
    let text = fs::read_to_string(&path).unwrap();
    serde_saphyr::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn checkouts_do_not_persist_credentials() {
    for name in [
        "ci.yml",
        "release.yml",
        "reproducible-build.yml",
        "terraform-module-sync.yml",
    ] {
        let wf = workflow(name);
        let mut count = 0;
        for (job_name, job) in wf["jobs"].as_object().unwrap() {
            let Some(steps) = job["steps"].as_array() else {
                continue;
            };
            for step in steps {
                let uses = step["uses"].as_str().unwrap_or("");
                if uses.starts_with("actions/checkout@") {
                    count += 1;
                    assert_eq!(
                        step["with"]["persist-credentials"], false,
                        "{name}: {job_name} persists checkout credentials"
                    );
                }
            }
        }
        assert!(count > 0, "{name}: no checkout steps found");
    }
}

#[test]
fn release_scripts_do_not_embed_workflow_expressions() {
    let wf = workflow("release.yml");
    for (job_name, job) in wf["jobs"].as_object().unwrap() {
        for step in job["steps"].as_array().unwrap() {
            if let Some(run) = step["run"].as_str() {
                assert!(
                    !run.contains("${{"),
                    "release.yml: {job_name} embeds a workflow expression in a script"
                );
            }
        }
    }
    assert_eq!(wf["concurrency"]["cancel-in-progress"], false);
    assert!(wf["concurrency"]["group"].is_string());
}

#[test]
fn semgrep_installation_requires_hashes() {
    let wf = workflow("security-gates.yml");
    let steps = wf["jobs"]["semgrep-rules"]["steps"].as_array().unwrap();
    let install = steps
        .iter()
        .filter_map(|s| s["run"].as_str())
        .find(|run| run.contains("pip install"))
        .expect("Semgrep installation step");
    assert!(install.contains("--require-hashes"));
    assert!(install.contains("-r .github/workflows/semgrep-requirements.txt"));

    let lock =
        fs::read_to_string(root().join(".github/workflows/semgrep-requirements.txt")).unwrap();
    let mut packages: Vec<String> = Vec::new();
    let mut hashes = 0;
    for line in lock.lines() {
        if !line.is_empty() && !line.starts_with('#') && !line.starts_with(' ') {
            if let Some(previous) = packages.last() {
                assert!(hashes > 0, "missing hashes for {previous}");
            }
            assert!(line.contains("=="), "unpinned dependency: {line}");
            packages.push(line.to_string());
            hashes = 0;
        } else if line.trim_start().starts_with("--hash=sha256:") {
            hashes += 1;
        }
    }
    assert!(packages.iter().any(|p| p.starts_with("semgrep==")));
    assert!(hashes > 0);
}

#[test]
fn rekor_monitor_passes_repository_through_environment() {
    let wf = workflow("rekor-monitor.yml");
    assert_eq!(
        wf["concurrency"]["group"],
        "${{ github.workflow }}-${{ github.ref }}"
    );
    assert_eq!(wf["concurrency"]["cancel-in-progress"], false);

    let job = &wf["jobs"]["monitor"];
    assert_eq!(job["name"], "Monitor Rekor transparency log");
    let steps = job["steps"].as_array().unwrap();
    let commands: Vec<&str> = steps
        .iter()
        .filter_map(|step| step["run"].as_str())
        .collect();
    assert!(!commands.is_empty());
    for command in &commands {
        assert!(
            !command.contains("${{"),
            "rekor-monitor.yml embeds a workflow expression in a script"
        );
    }
    assert_eq!(
        commands,
        [
            "cargo xtask rekor-monitor --repo \"$GITHUB_REPOSITORY\" --report rekor-monitor-report.json"
        ]
    );
}
