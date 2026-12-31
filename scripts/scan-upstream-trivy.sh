#!/usr/bin/env bash
# Install a pinned Trivy release, verify its checksum and Sigstore signature,
# and scan for high and critical misconfigurations.
set -euo pipefail
umask 077

# Ignore inherited Trivy settings that could change or weaken the scan.
for var in $(compgen -e); do
  case "$var" in
    TRIVY_*) unset "$var" ;;
  esac
done

TRIVY_VERSION="0.77.0"
TRIVY_SHA256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
COSIGN_RELEASE="v3.1.5"

if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
  echo "scan-upstream-trivy: only Linux x86_64 is supported" >&2
  exit 1
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

base_tmp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
dir="$(mktemp -d "$base_tmp/trivy-upstream.XXXXXX")"
trap 'rm -rf "$dir"' EXIT

if [ -n "${RUNNER_TEMP:-}" ]; then
  cosign_bin="$RUNNER_TEMP/cosign-$COSIGN_RELEASE/cosign"
else
  cosign_bin="$(command -v cosign || true)"
fi
if [ -z "$cosign_bin" ] || [ ! -x "$cosign_bin" ]; then
  echo "scan-upstream-trivy: Cosign is required to verify the Trivy release" >&2
  exit 1
fi

asset="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
base_url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"

download() {
  curl --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --retry 3 --connect-timeout 20 --max-time 300 \
    --output "$2" "$1"
}

download "$base_url/$asset" "$dir/$asset"
download "$base_url/$asset.sigstore.json" "$dir/$asset.sigstore.json"

printf '%s  %s\n' "$TRIVY_SHA256" "$dir/$asset" | sha256sum --check --strict -

"$cosign_bin" verify-blob \
  --bundle "$dir/$asset.sigstore.json" \
  --certificate-identity "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v${TRIVY_VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "$dir/$asset"

mkdir "$dir/bin"
tar --no-same-owner -xzf "$dir/$asset" -C "$dir/bin" trivy
chmod 0700 "$dir/bin/trivy"
trivy="$dir/bin/trivy"
"$trivy" --version

status=0
for target in docs/helm-compatibility-matrix.json Dockerfile; do
  "$trivy" config \
    --config "" \
    --ignorefile "" \
    --cache-dir "$dir/cache" \
    --severity CRITICAL,HIGH \
    --exit-code 1 \
    --format table \
    "$target" || status=1
done
exit "$status"
