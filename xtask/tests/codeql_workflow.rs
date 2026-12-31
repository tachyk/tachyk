use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn codeql_does_not_persist_credentials_and_uses_pinned_rust() {
    let root = root();
    let text = fs::read_to_string(root.join(".github/workflows/codeql.yml")).unwrap();
    let wf: Value = serde_saphyr::from_str(&text).unwrap();
    let steps = wf["jobs"]["analyze"]["steps"].as_array().unwrap();
    let uses = |s: &Value| s["uses"].as_str().unwrap_or("").to_string();

    let checkouts: Vec<_> = steps
        .iter()
        .filter(|s| uses(s).starts_with("actions/checkout@"))
        .collect();
    assert!(!checkouts.is_empty());
    for checkout in checkouts {
        assert_eq!(checkout["with"]["persist-credentials"], false);
    }

    assert!(
        !steps
            .iter()
            .any(|s| uses(s).starts_with("dtolnay/rust-toolchain@"))
    );
    let install = steps
        .iter()
        .position(|s| s["name"] == "Install Rust toolchain")
        .expect("CodeQL must install Rust");
    let analyze = steps
        .iter()
        .position(|s| uses(s).starts_with("github/codeql-action/init@"))
        .expect("CodeQL initialization step");
    assert!(install < analyze);

    let step = &steps[install];
    assert_eq!(step["if"], "matrix.language == 'rust'");
    assert_eq!(step["shell"], "bash");
    assert!(step.get("continue-on-error").is_none());
    let run = step["run"].as_str().unwrap();
    assert!(run.contains("set -euo pipefail"));
    assert!(run.contains("rust-toolchain.toml"));
    assert!(run.contains("toolchain install"));
    let download = run
        .find("https://static.rust-lang.org/rustup/archive/")
        .expect("rustup fallback must download a versioned release");
    let verify = run
        .find("sha256sum -c")
        .expect("rustup fallback must verify its checksum");
    let execute = run
        .find("chmod 0700")
        .expect("verified rustup must be made executable");
    assert!(download < verify && verify < execute);
    assert!(
        !run.lines()
            .any(|line| line.trim_end().ends_with("| sh") || line.contains("| sh -"))
    );
}
