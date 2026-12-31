#!/usr/bin/env bash
# Run the pinned official Semgrep container image without a Docker daemon.
#
# The self-hosted Hetzner runners have no Docker daemon, so this script exports
# the digest-pinned image filesystem with crane and runs Semgrep from it inside
# an unprivileged user namespace (unshare --root). crane and the image are
# pinned and verified before use.
#
# Usage: scripts/run-semgrep-image.sh <semgrep args...>
# SEMGREP_OUTPUT_DIR: optional directory that receives files Semgrep writes to /out.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image_file="${repo_root}/.github/semgrep-image/Dockerfile"
work="${RUNNER_TEMP:-$(mktemp -d)}/semgrep-image"

crane_version="0.22.1"
crane_sha256="0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0"

for tool in unshare tar sha256sum curl; do
  command -v "$tool" >/dev/null || { echo "::error::Required tool '$tool' is not available"; exit 1; }
done

# Read the digest-pinned image reference from the Dockerfile that Dependabot updates.
image="$(awk '$1 == "FROM" { print $2 }' "$image_file" | tail -n 1)"
if [[ ! "$image" =~ ^docker\.io/semgrep/semgrep:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$ ]]; then
  echo "::error::Expected a digest-pinned docker.io/semgrep/semgrep image in .github/semgrep-image/Dockerfile, got '${image}'"
  exit 1
fi

rootfs="$work/rootfs"
out="$work/out"
if [ ! -x "$rootfs/usr/bin/semgrep" ]; then
  rm -rf -- "$work"
  mkdir -p "$rootfs" "$out"
  cd "$work"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 5 --location --silent --show-error --fail \
    --output crane.tgz \
    "https://github.com/google/go-containerregistry/releases/download/v${crane_version}/go-containerregistry_Linux_x86_64.tar.gz"
  echo "${crane_sha256}  crane.tgz" | sha256sum -c -
  tar -xzf crane.tgz crane

  echo "Exporting ${image}"
  ./crane export --platform linux/amd64 "$image" image.tar
  tar -xf image.tar -C rootfs
  rm -f image.tar
  cd "$repo_root"
fi
mkdir -p "$rootfs/src" "$rootfs/out" "$out"

# Run Semgrep from the image root filesystem in an unprivileged user namespace.
# The workspace is mounted read-only at /src and the output directory at /out.
status=0
unshare -Urmpf --propagation unchanged sh -c '
  set -eu
  rootfs="$1"; src="$2"; out="$3"; shift 3
  mount --rbind /dev "$rootfs/dev"
  mount --rbind /proc "$rootfs/proc"
  mount -t tmpfs tmpfs "$rootfs/tmp"
  mount --bind "$src" "$rootfs/src"
  mount -o remount,ro,bind "$rootfs/src"
  mount --bind "$out" "$rootfs/out"
  exec unshare -R "$rootfs" --wd=/src env -i \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME=/tmp SEMGREP_IN_DOCKER=1 SEMGREP_SEND_METRICS=off "$@"
' run-semgrep "$rootfs" "$repo_root" "$out" semgrep "$@" || status=$?

if [ -n "${SEMGREP_OUTPUT_DIR:-}" ]; then
  mkdir -p "$SEMGREP_OUTPUT_DIR"
  for f in "$out"/*; do
    [ -e "$f" ] && cp -f "$f" "$SEMGREP_OUTPUT_DIR"/
  done
fi
exit "$status"
