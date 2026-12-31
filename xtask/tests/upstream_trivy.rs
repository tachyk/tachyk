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

fn executable(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn run_trivy_case(case: &str) {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let tmp = tempfile::Builder::new()
        .prefix("trivy-regression-")
        .tempdir()
        .unwrap();
    let base = tmp.path();
    let repo = base.join("repo");
    fs::create_dir_all(repo.join("scripts")).unwrap();
    fs::create_dir_all(repo.join("docs")).unwrap();
    fs::write(repo.join("docs/helm-compatibility-matrix.json"), "{}").unwrap();
    fs::write(repo.join("Dockerfile"), "FROM scratch\n").unwrap();

    let scanner = r#"#!/bin/bash
if [ "$1" = "--version" ]; then echo "test trivy"; exit 0; fi
echo "scan $*" >> "$TEST_LOG"
if env | grep -q '^TRIVY_'; then echo "inherited Trivy environment" >> "$TEST_LOG"; exit 9; fi
for arg in "$@"; do target="$arg"; done
if [ "$TEST_CASE" = "matrix-finding" ] && [ "$target" = "docs/helm-compatibility-matrix.json" ]; then exit 1; fi
if [ "$TEST_CASE" = "dockerfile-finding" ] && [ "$target" = "Dockerfile" ]; then exit 1; fi
exit 0
"#;
    let archive = base.join("fixture.tar.gz");
    {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut tar = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(scanner.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, "trivy", scanner.as_bytes())
            .unwrap();
        let bytes = tar.into_inner().unwrap().finish().unwrap();
        fs::write(&archive, bytes).unwrap();
    }

    let mut source = fs::read_to_string(root().join("scripts/scan-upstream-trivy.sh")).unwrap();
    if case != "checksum-mismatch" {
        use sha2::{Digest, Sha256};
        let digest: String = Sha256::digest(fs::read(&archive).unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let prefix = "TRIVY_SHA256=\"";
        assert_eq!(source.matches(prefix).count(), 1);
        let start = source.find(prefix).unwrap() + prefix.len();
        let pinned = source.get(start..start + 64).unwrap();
        assert!(
            pinned
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(source.as_bytes().get(start + 64), Some(&b'"'));
        source.replace_range(start..start + 64, &digest);
    }
    fs::write(repo.join("scripts/scan-upstream-trivy.sh"), source).unwrap();

    let mocks = base.join("mocks");
    executable(
        &mocks.join("uname"),
        r#"#!/bin/bash
case "$1" in
  -s) echo Linux ;;
  -m) if [ "$TEST_CASE" = "unsupported-platform" ]; then echo riscv64; else echo x86_64; fi ;;
  *) exit 1 ;;
esac
"#,
    );
    executable(
        &mocks.join("curl"),
        r#"#!/bin/bash
out=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    *) url="$1"; shift ;;
  esac
done
echo "download $url" >> "$TEST_LOG"
if [ "$TEST_CASE" = "download-failure" ]; then
  echo "curl: (22) The requested URL returned error: 404" >&2
  exit 22
fi
case "$url" in
  *.sigstore.json)
    if [ "$TEST_CASE" = "bundle-download-failure" ]; then exit 22; fi
    echo '{}' > "$out" ;;
  *) cp "$TEST_ARCHIVE" "$out" ;;
esac
"#,
    );

    let runner = base.join("runner");
    fs::create_dir(&runner).unwrap();
    if case != "missing-cosign" {
        executable(
            &runner.join("cosign-v3.1.5/cosign"),
            r#"#!/bin/bash
echo "verify $*" >> "$TEST_LOG"
if [ "$TEST_CASE" = "signature-failure" ]; then exit 1; fi
exit 0
"#,
        );
    }

    let log = base.join("log");
    fs::write(&log, "").unwrap();
    let mut paths = vec![mocks];
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let output_path = base.join("output");
    let output_file = fs::File::create(&output_path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut child = loop {
        let spawned = Command::new("/bin/bash")
            .arg(repo.join("scripts/scan-upstream-trivy.sh"))
            .env("PATH", std::env::join_paths(&paths).unwrap())
            .env("RUNNER_TEMP", &runner)
            .env("TEST_LOG", &log)
            .env("TEST_CASE", case)
            .env("TEST_ARCHIVE", &archive)
            .env("TRIVY_EXIT_CODE", "0")
            .env("TRIVY_SEVERITY", "LOW")
            .stdout(Stdio::from(output_file.try_clone().unwrap()))
            .stderr(Stdio::from(output_file.try_clone().unwrap()))
            .spawn();
        match spawned {
            Ok(child) => break child,
            // A parallel test can fork while a newly written mock is still open.
            Err(e)
                if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("run Trivy regression tests: {e}"),
        }
    };
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{case}: Trivy regression test timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let output = fs::read_to_string(output_path).unwrap();
    let log_text = fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = log_text.lines().collect();
    let scans: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| l.starts_with("scan "))
        .collect();
    let verifies: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| l.starts_with("verify "))
        .collect();
    let require = |condition: bool, message: &str| {
        assert!(
            condition,
            "{case}: {message}\nexit={status}\n{output}\n{log_text}"
        );
    };

    let leftovers = fs::read_dir(&runner)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("trivy-upstream.")
        });
    require(!leftovers, "temporary files were not removed");
    for line in lines.iter().filter(|l| l.starts_with("download ")) {
        require(
            line.starts_with("download https://github.com/aquasecurity/trivy/releases/download/v"),
            "download did not use the pinned GitHub release",
        );
    }

    match case {
        "success" => {
            require(status.success(), "verified scan failed");
            require(verifies.len() == 1, "signature was not verified");
            require(
                verifies[0].contains("--certificate-identity https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v"),
                "signer identity was not pinned",
            );
            require(
                verifies[0].contains(
                    "--certificate-oidc-issuer https://token.actions.githubusercontent.com",
                ),
                "OIDC issuer was not pinned",
            );
            require(scans.len() == 2, "expected two scans");
        }
        "matrix-finding" | "dockerfile-finding" => {
            require(!status.success(), "scan findings did not fail the job");
            require(scans.len() == 2, "expected both scans to run");
        }
        _ => {
            require(!status.success(), "failure was not blocking");
            require(
                scans.is_empty(),
                "scanner ran after a verification or installation failure",
            );
            if case == "checksum-mismatch" {
                require(
                    verifies.is_empty(),
                    "checksum mismatch should stop before signature verification",
                );
            }
            if case == "download-failure" {
                require(output.contains("404"), "download error was not reported");
            }
        }
    }
    for scan in &scans {
        require(
            scan.contains("--severity CRITICAL,HIGH"),
            "severity threshold changed",
        );
        require(scan.contains("--exit-code 1"), "scan is not blocking");
        require(
            !scan.contains("--ignore-unfixed"),
            "unfixed findings are ignored",
        );
    }

    println!("{case}: ok");
}

#[test]
fn trivy_installation_and_scan_fail_closed() {
    for case in [
        "success",
        "download-failure",
        "bundle-download-failure",
        "checksum-mismatch",
        "signature-failure",
        "missing-cosign",
        "unsupported-platform",
        "matrix-finding",
        "dockerfile-finding",
    ] {
        run_trivy_case(case);
    }
}

// Run the same regression cases without Python on PATH, reproducing runners
// that do not provide a Python interpreter.
#[cfg(unix)]
#[test]
fn trivy_regression_tests_run_without_python() {
    let tmp = tempfile::tempdir().unwrap();
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("python") {
                continue;
            }
            let dest = tmp.path().join(&name);
            if dest.symlink_metadata().is_err() && entry.path().is_file() {
                std::os::unix::fs::symlink(entry.path(), &dest).unwrap();
            }
        }
    }
    assert!(tmp.path().join("bash").is_file(), "bash is required");
    assert!(tmp.path().join("python3").symlink_metadata().is_err());
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "trivy_installation_and_scan_fail_closed",
            "--exact",
            "--nocapture",
        ])
        .env("PATH", tmp.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "the Trivy regression test did not run"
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
            .position(|s| {
                s["uses"] == "./.github/actions/install-cosign"
                    || s["uses"] == "$/.github/actions/install-cosign"
            })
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
