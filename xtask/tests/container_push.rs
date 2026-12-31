#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

const DIGEST: &str = "sha256:c1e119b287ff2b54833b09c79b4e918a49ce5dd7c1a8dee54c119cf9a5a5a94b";

struct Run {
    _dir: TempDir,
    success: bool,
    output: String,
    errors: String,
    calls: Vec<String>,
    sleeps: Vec<String>,
}

fn run(mode: &str, tags: &str) -> Run {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let text = fs::read_to_string(root.join(".github/workflows/container.yml")).unwrap();
    let wf: Value = serde_saphyr::from_str(&text).unwrap();
    let steps = wf["jobs"]["image"]["steps"].as_array().unwrap();
    let step = steps.iter().find(|s| s["id"] == "push").unwrap();
    assert_eq!(step["if"], "github.event_name != 'pull_request'");
    assert!(step.get("continue-on-error").is_none());

    let dir = TempDir::new().unwrap();
    let base = dir.path();
    let crane = r#"#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$FIXTURE/calls"
digest=sha256:c1e119b287ff2b54833b09c79b4e918a49ce5dd7c1a8dee54c119cf9a5a5a94b
other=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
case "$1" in
  push)
    if [[ "$MODE" == push-fails ]]; then
      # Even if a failed push prints a digest, nothing may be published for signing.
      echo "$IMAGE@$digest"
      exit 1
    fi
    echo "progress" >&2
    case "$MODE" in
      malformed) echo "" ;;
      foreign) echo "ghcr.io/other/image@$digest" ;;
      injected) echo "$IMAGE@$digest"; echo "unexpected=value" ;;
      push-mismatch) echo "$IMAGE@$other" ;;
      *) echo "$IMAGE@$digest" ;;
    esac
    ;;
  digest)
    if [[ "$2" == --tarball ]]; then
      echo "$digest"
      exit 0
    fi
    if [[ "$2" != "$IMAGE@$digest" ]]; then
      echo "Error: MANIFEST_UNKNOWN: manifest unknown" >&2
      exit 1
    fi
    echo lookup >> "$FIXTURE/lookups"
    count=$(wc -l < "$FIXTURE/lookups")
    case "$MODE" in
      transient)
        if (( count <= 2 )); then
          echo "HEAD request failed, falling back on GET: HEAD https://ghcr.io/v2/tachyk/tachyk/manifests/$digest: unexpected status code 404 Not Found" >&2
          echo "Error: GET https://ghcr.io/v2/tachyk/tachyk/manifests/$digest: MANIFEST_UNKNOWN: manifest unknown" >&2
          exit 1
        fi
        ;;
      unavailable)
        echo "Error: MANIFEST_UNKNOWN: manifest unknown" >&2
        exit 1
        ;;
      unauthorized)
        echo "Error: UNAUTHORIZED: authentication required" >&2
        exit 1
        ;;
      registry-mismatch)
        echo "$other"
        exit 0
        ;;
    esac
    echo "$digest"
    ;;
  *) exit 2 ;;
esac
"#;
    let sleep = r#"#!/usr/bin/env bash
set -euo pipefail
echo "$1" >> "$FIXTURE/sleeps"
"#;
    for (name, content) in [("crane", crane), ("sleep", sleep)] {
        let p = base.join(name);
        fs::write(&p, content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(base.join("image-tags"), tags).unwrap();
    fs::write(base.join("output"), "").unwrap();
    let out = Command::new("bash")
        .args(["--noprofile", "--norc", "-e", "-o", "pipefail", "-c"])
        .arg(step["run"].as_str().unwrap())
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", base.display()))
        .env("RUNNER_TEMP", base)
        .env("FIXTURE", base)
        .env("MODE", mode)
        .env("IMAGE", "ghcr.io/tachyk/tachyk")
        .env("IMAGE_TAR", base.join("image.tar"))
        .env("GITHUB_OUTPUT", base.join("output"))
        .output()
        .unwrap();
    let lines = |name: &str| -> Vec<String> {
        fs::read_to_string(base.join(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    };
    Run {
        success: out.status.success(),
        output: fs::read_to_string(base.join("output")).unwrap(),
        errors: String::from_utf8_lossy(&out.stderr).into_owned(),
        calls: lines("calls"),
        sleeps: lines("sleeps"),
        _dir: dir,
    }
}

const TAGS: &str = "ghcr.io/tachyk/tachyk:sha-bc0b187\nghcr.io/tachyk/tachyk:main\n";

#[test]
fn signing_digest_comes_from_successful_pushes() {
    let r = run("success", TAGS);
    assert!(r.success, "{}", r.errors);
    assert_eq!(r.output, format!("digest={DIGEST}\n"));
    assert!(r.sleeps.is_empty());
    let pushes: Vec<_> = r.calls.iter().filter(|c| c.starts_with("push ")).collect();
    assert_eq!(pushes.len(), 2);
    let lookups: Vec<_> = r
        .calls
        .iter()
        .filter(|c| c.starts_with("digest ") && !c.starts_with("digest --tarball "))
        .cloned()
        .collect();
    assert_eq!(lookups, [format!("digest ghcr.io/tachyk/tachyk@{DIGEST}")]);
}

#[test]
fn delayed_digest_visibility_is_retried_with_backoff() {
    let r = run("transient", TAGS);
    assert!(r.success, "{}", r.errors);
    assert_eq!(r.output, format!("digest={DIGEST}\n"));
    assert_eq!(r.sleeps, ["2", "4"]);
    assert_eq!(
        r.calls.iter().filter(|c| c.starts_with("push ")).count(),
        2,
        "retrying the lookup must not push the image again"
    );
}

#[test]
fn container_push_fails_closed() {
    for mode in [
        "push-fails",
        "malformed",
        "foreign",
        "injected",
        "push-mismatch",
        "unauthorized",
        "registry-mismatch",
        "unavailable",
    ] {
        let r = run(mode, TAGS);
        assert!(!r.success, "{mode} unexpectedly succeeded");
        assert!(r.output.is_empty(), "{mode} emitted {}", r.output);
        if mode == "unavailable" {
            assert_eq!(r.sleeps, ["2", "4", "8", "16", "32", "64"]);
        } else {
            assert!(r.sleeps.is_empty(), "{mode} retried: {:?}", r.sleeps);
        }
    }
    let r = run("success", "");
    assert!(!r.success);
    assert!(r.output.is_empty());
}
