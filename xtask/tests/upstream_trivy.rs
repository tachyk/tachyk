use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn workflow(path: &Path) -> Value {
    let text = fs::read_to_string(path).unwrap();
    serde_saphyr::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn trivy_installation_and_scan_fail_closed() {
    let output = Command::new("python3")
        .arg(root().join("scripts/test-scan-upstream-trivy.py"))
        .output()
        .expect("run Trivy regression tests");
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn upstream_cve_workflow_runs_verified_blocking_scans() {
    let wf = workflow(&root().join(".github/workflows/upstream-cve-check.yml"));
    assert_eq!(wf["permissions"], serde_json::json!({"contents": "read"}));
    for job in ["daily-upstream-feeds-and-trivy", "pull-request-trivy"] {
        let steps = wf["jobs"][job]["steps"].as_array().unwrap();
        let cosign = steps
            .iter()
            .position(|s| s["uses"] == "./.github/actions/install-cosign")
            .expect("Cosign installation step");
        let scan = steps
            .iter()
            .position(|s| s["run"] == "bash scripts/scan-upstream-trivy.sh")
            .expect("verified Trivy scan step");
        assert!(cosign < scan);
        for step in [&steps[cosign], &steps[scan]] {
            assert!(step.get("if").is_none());
            assert!(step.get("continue-on-error").is_none());
        }
        assert!(wf["jobs"][job].get("continue-on-error").is_none());
        for step in steps {
            let uses = step["uses"].as_str().unwrap_or("");
            assert!(!uses.starts_with("aquasecurity/trivy-action"));
            assert!(!uses.starts_with("aquasecurity/setup-trivy"));
            if uses.split('@').next() == Some("actions/checkout") {
                assert_eq!(step["with"]["persist-credentials"], false);
            }
        }
    }
    assert_eq!(
        wf["jobs"]["pull-request-trivy"]["runs-on"],
        serde_json::json!(["self-hosted", "Linux", "X64", "hetzner", "tachyk-ephemeral"])
    );
    assert_eq!(
        wf["jobs"]["daily-upstream-feeds-and-trivy"]["if"],
        "github.ref == 'refs/heads/main' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || github.event_name == 'push')"
    );
    let offline = wf["jobs"]["offline-cve-coverage"]["runs-on"]
        .as_str()
        .unwrap();
    assert!(offline.contains("github.ref == 'refs/heads/main'"));
    assert!(
        offline.ends_with(
            r#"|| '["self-hosted", "Linux", "X64", "hetzner", "tachyk-ephemeral"]') }}"#
        )
    );
}

#[test]
fn workflow_runners_use_hetzner_except_macos_release() {
    let dir = root().join(".github/workflows");
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("yml") {
            continue;
        }
        let wf = workflow(&path);
        for (name, job) in wf["jobs"].as_object().unwrap() {
            let runner = &job["runs-on"];
            if runner.is_null() {
                continue;
            }
            let text = runner.to_string();
            if path.file_name().unwrap() == "release.yml" && name == "build-macos" {
                assert_eq!(text, "\"macos-latest\"");
                continue;
            }
            assert!(
                !text.contains("ubuntu") && !text.contains("windows") && !text.contains("macos"),
                "{} job {name} uses a GitHub-hosted runner: {text}",
                path.display()
            );
        }
    }
}
