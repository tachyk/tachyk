#!/usr/bin/env python3
"""Offline regression tests for the verified Trivy installation and scan."""

import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "scan-upstream-trivy.sh"


def executable(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    path.chmod(0o755)


def run_case(case):
    with tempfile.TemporaryDirectory(prefix="trivy-regression-") as tmp:
        base = Path(tmp)
        repo = base / "repo"
        (repo / "scripts").mkdir(parents=True)
        (repo / "docs").mkdir()
        (repo / "docs" / "helm-compatibility-matrix.json").write_text("{}")
        (repo / "Dockerfile").write_text("FROM scratch\n")

        scanner = r'''#!/bin/bash
if [ "$1" = "--version" ]; then echo "test trivy"; exit 0; fi
echo "scan $*" >> "$TEST_LOG"
if env | grep -q '^TRIVY_'; then echo "inherited Trivy environment" >> "$TEST_LOG"; exit 9; fi
for arg in "$@"; do target="$arg"; done
if [ "$TEST_CASE" = "matrix-finding" ] && [ "$target" = "docs/helm-compatibility-matrix.json" ]; then exit 1; fi
if [ "$TEST_CASE" = "dockerfile-finding" ] && [ "$target" = "Dockerfile" ]; then exit 1; fi
exit 0
'''
        archive = base / "fixture.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            data = scanner.encode()
            info = tarfile.TarInfo("trivy")
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))

        source = SCRIPT.read_text()
        if case != "checksum-mismatch":
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            source, count = re.subn(
                r'TRIVY_SHA256="[0-9a-f]{64}"',
                'TRIVY_SHA256="' + digest + '"',
                source,
            )
            assert count == 1
        (repo / "scripts" / SCRIPT.name).write_text(source)

        mocks = base / "mocks"
        executable(mocks / "uname", """#!/bin/bash
case "$1" in
  -s) echo Linux ;;
  -m) if [ "$TEST_CASE" = "unsupported-platform" ]; then echo riscv64; else echo x86_64; fi ;;
  *) exit 1 ;;
esac
""")
        executable(mocks / "curl", r'''#!/bin/bash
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
''')

        runner = base / "runner"
        runner.mkdir()
        if case != "missing-cosign":
            executable(runner / "cosign-v3.1.5" / "cosign", """#!/bin/bash
echo "verify $*" >> "$TEST_LOG"
if [ "$TEST_CASE" = "signature-failure" ]; then exit 1; fi
exit 0
""")

        log = base / "log"
        log.touch()
        env = os.environ.copy()
        env.update({
            "PATH": str(mocks) + os.pathsep + env.get("PATH", ""),
            "RUNNER_TEMP": str(runner),
            "TEST_LOG": str(log),
            "TEST_CASE": case,
            "TEST_ARCHIVE": str(archive),
            "TRIVY_EXIT_CODE": "0",
            "TRIVY_SEVERITY": "LOW",
        })
        result = subprocess.run(
            [shutil.which("bash"), str(repo / "scripts" / SCRIPT.name)],
            env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=30,
        )
        lines = log.read_text().splitlines()
        scans = [line for line in lines if line.startswith("scan ")]
        verifies = [line for line in lines if line.startswith("verify ")]
        downloads = [line for line in lines if line.startswith("download ")]

        def require(condition, message):
            if not condition:
                raise AssertionError(
                    f"{case}: {message}\nexit={result.returncode}\n"
                    + result.stdout + "\n" + "\n".join(lines)
                )

        leftovers = list(runner.glob("trivy-upstream.*"))
        require(not leftovers, "temporary files were not removed")
        for line in downloads:
            require(
                line.startswith("download https://github.com/aquasecurity/trivy/releases/download/v"),
                "download did not use the pinned GitHub release",
            )

        if case == "success":
            require(result.returncode == 0, "verified scan failed")
            require(len(verifies) == 1, "signature was not verified")
            require("--certificate-identity https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v" in verifies[0], "signer identity was not pinned")
            require("--certificate-oidc-issuer https://token.actions.githubusercontent.com" in verifies[0], "OIDC issuer was not pinned")
            require(len(scans) == 2, "expected two scans")
        elif case in ("matrix-finding", "dockerfile-finding"):
            require(result.returncode != 0, "scan findings did not fail the job")
            require(len(scans) == 2, "expected both scans to run")
        else:
            require(result.returncode != 0, "failure was not blocking")
            require(not scans, "scanner ran after a verification or installation failure")
            if case == "checksum-mismatch":
                require(not verifies, "checksum mismatch should stop before signature verification")
            if case == "download-failure":
                require("404" in result.stdout, "download error was not reported")

        for scan in scans:
            require("--severity CRITICAL,HIGH" in scan, "severity threshold changed")
            require("--exit-code 1" in scan, "scan is not blocking")
            require("--ignore-unfixed" not in scan, "unfixed findings are ignored")
        print(f"{case}: ok")


if __name__ == "__main__":
    for name in [
        "success",
        "download-failure",
        "bundle-download-failure",
        "checksum-mismatch",
        "signature-failure",
        "missing-cosign",
        "unsupported-platform",
        "matrix-finding",
        "dockerfile-finding",
    ]:
        run_case(name)
