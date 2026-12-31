use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn workflows() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows")
}

fn workflow(name: &str) -> Value {
    let text = fs::read_to_string(workflows().join(name)).unwrap();
    serde_saphyr::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn triggers(wf: &Value) -> &Value {
    wf.get("on").unwrap_or(&wf["true"])
}

#[test]
fn only_pull_request_runs_are_cancelled_by_concurrency() {
    let mut count = 0;
    for entry in fs::read_dir(workflows()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("yml") {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap();
        let wf = workflow(name);
        let mut blocks = vec![&wf["concurrency"]];
        for job in wf["jobs"].as_object().unwrap().values() {
            blocks.push(&job["concurrency"]);
        }
        for block in blocks {
            let cancel = &block["cancel-in-progress"];
            assert!(
                cancel.is_null()
                    || cancel == false
                    || cancel == "${{ github.event_name == 'pull_request' }}",
                "{name}: unexpected cancellation rule {cancel}"
            );
        }
        if triggers(&wf).get("pull_request").is_some() {
            count += 1;
            assert_eq!(
                wf["concurrency"]["cancel-in-progress"],
                "${{ github.event_name == 'pull_request' }}",
                "{name}: pull request workflow needs concurrency cancellation"
            );
            let group = wf["concurrency"]["group"].as_str().unwrap();
            assert!(group.contains("github.event.pull_request.number"), "{name}");
        }
    }
    assert!(count > 0);
}

#[test]
fn required_workflows_start_for_every_pull_request() {
    for name in ["ci.yml", "security-gates.yml"] {
        let wf = workflow(name);
        let pr = triggers(&wf)
            .get("pull_request")
            .unwrap_or_else(|| panic!("{name} has no pull_request trigger"));
        assert!(pr.get("paths").is_none(), "{name}");
        assert!(pr.get("paths-ignore").is_none(), "{name}");
    }
    let ci = workflow("ci.yml");
    assert_eq!(ci["jobs"]["check"]["name"], "check");
    let condition = ci["jobs"]["check"]["if"].as_str().unwrap();
    assert!(condition.contains("!cancelled()"));
    assert!(condition.contains("docs_only"));
    let dco_steps = ci["jobs"]["dco"]["steps"].as_array().unwrap();
    for command in ["cargo xtask hygiene", "cargo xtask docs-check"] {
        assert!(dco_steps.iter().any(|s| s["run"] == command), "{command}");
    }
    let gates = workflow("security-gates.yml");
    for (job, name) in [
        (
            "workflow-lint",
            "Workflow security lint (zizmor, actionlint)",
        ),
        ("semgrep-rules", "Custom Semgrep security rules"),
        (
            "dependency-audit-gate",
            "Dependency audit gate (cargo-audit, cargo-deny)",
        ),
        (
            "trivy-scan",
            "Trivy security scan (filesystem and container)",
        ),
        (
            "attack-regression-tests",
            "Attack regression tests (cargo xtask security-tests)",
        ),
    ] {
        assert_eq!(gates["jobs"][job]["name"], name);
        assert!(gates["jobs"][job].get("if").is_none(), "{job}");
        assert!(
            gates["jobs"][job].get("continue-on-error").is_none(),
            "{job}"
        );
    }
}

#[test]
fn dependency_audit_and_rust_checks_run_once() {
    let mut audit = 0;
    let mut fmt = 0;
    let mut clippy = 0;
    for entry in fs::read_dir(workflows()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("yml") {
            continue;
        }
        let wf = workflow(path.file_name().unwrap().to_str().unwrap());
        for job in wf["jobs"].as_object().unwrap().values() {
            for step in job["steps"].as_array().into_iter().flatten() {
                match step["run"].as_str().unwrap_or("") {
                    "cargo audit --deny warnings" if step.get("working-directory").is_none() => {
                        audit += 1
                    }
                    "cargo fmt --all -- --check" => fmt += 1,
                    "cargo clippy --workspace --all-targets --locked -- -D warnings" => clippy += 1,
                    _ => {}
                }
            }
        }
    }
    assert_eq!((audit, fmt, clippy), (1, 1, 1));

    let reproducible = workflow("reproducible-build.yml");
    assert!(triggers(&reproducible).get("pull_request").is_none());
    assert!(triggers(&reproducible).get("push").is_some());
    assert!(triggers(&reproducible).get("schedule").is_some());
}
