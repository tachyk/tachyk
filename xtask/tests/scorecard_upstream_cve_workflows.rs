use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn workflow(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../.github/workflows")
        .join(name);
    let text = fs::read_to_string(&path).unwrap();
    serde_saphyr::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn scorecard_serializes_runs_without_cancelling_sarif_uploads() {
    let wf = workflow("scorecard.yml");
    assert_eq!(
        wf["concurrency"]["group"],
        "${{ github.workflow }}-${{ github.ref }}"
    );
    assert_eq!(wf["concurrency"]["cancel-in-progress"], false);
    let steps = wf["jobs"]["analysis"]["steps"].as_array().unwrap();
    assert!(steps.iter().any(|s| {
        s["uses"]
            .as_str()
            .unwrap_or("")
            .starts_with("github/codeql-action/upload-sarif@")
    }));
}

#[test]
fn upstream_cve_jobs_install_pinned_rust_and_use_self_repository_actions() {
    let wf = workflow("upstream-cve-check.yml");
    let codeql = workflow("codeql.yml");
    let reference = codeql["jobs"]["analyze"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Install Rust toolchain")
        .unwrap()["run"]
        .as_str()
        .unwrap();

    let jobs = wf["jobs"].as_object().unwrap();
    assert_eq!(jobs.len(), 3);
    for (name, job) in jobs {
        let steps = job["steps"].as_array().unwrap();
        let uses = |s: &Value| s["uses"].as_str().unwrap_or("").to_string();
        assert!(
            steps
                .iter()
                .all(|s| !uses(s).starts_with("./")
                    && !uses(s).starts_with("dtolnay/rust-toolchain@")),
            "{name}: unexpected local or external Rust action"
        );
        let isolation = steps
            .iter()
            .position(|s| uses(s) == "$/.github/actions/isolate-cargo-home")
            .unwrap_or_else(|| panic!("{name}: missing Cargo home isolation"));
        let installs: Vec<_> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| s["name"] == "Install Rust toolchain")
            .collect();
        assert_eq!(installs.len(), 1, "{name}");
        let (index, step) = installs[0];
        assert!(isolation < index, "{name}: isolate Cargo before Rust setup");
        assert_eq!(step["shell"], "bash", "{name}");
        assert!(step.get("if").is_none(), "{name}");
        assert!(step.get("continue-on-error").is_none(), "{name}");
        let run = step["run"].as_str().unwrap();
        assert_eq!(
            run.replace("upstream-cve-rustup", "codeql-rustup"),
            reference,
            "{name}: Rust setup must match the verified CodeQL setup"
        );
        assert!(
            run.contains("toolchain install \"$toolchain\" --profile minimal --no-self-update"),
            "{name}"
        );
    }
}
