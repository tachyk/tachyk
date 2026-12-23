#!/usr/bin/env bash
# Build a minimal, immutable EROFS + composefs rootfs for tachyk OS
# and compute its fs-verity root digest.
#
# Rootfs contents:
#   /init                             (static PID 1 launcher)
#   /usr/bin/tachyk                   (static tachyk binary)
#   /usr/bin/crun                     (static OCI container runtime)
#   /etc/ssl/certs/ca-certificates.crt
#   /etc/sysctl-hardening.conf
#   /etc/os-release
#
# Zero shell (/bin/sh), zero SSH, zero package manager.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

TACHYK_BIN="${TACHYK_BIN:-}"
CRUN_BIN="${CRUN_BIN:-/usr/bin/crun}"
INIT_BIN="${INIT_BIN:-}"
CA_BUNDLE="${CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
SYSCTL_CONF="${SYSCTL_CONF:-${SCRIPT_DIR}/sysctl-hardening.conf}"
OUTPUT_DIR="${OUTPUT_DIR:-${SCRIPT_DIR}/out}"
ARCH="${ARCH:-$(uname -m)}"
VERSION="${VERSION:-0.3.0}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
ALLOW_EROFS_ONLY="${ALLOW_EROFS_ONLY:-0}"

export SOURCE_DATE_EPOCH
export TZ=UTC
export LC_ALL=C

usage() {
  cat <<'EOF'
Usage: composefs-build.sh [options]

Options:
  --tachyk-bin PATH     Path to static tachyk binary (required)
  --crun-bin PATH       Path to static crun binary (default: /usr/bin/crun)
  --init-bin PATH       Path to static PID 1 init binary (compiled from init.c if omitted)
  --ca-bundle PATH      Path to CA certificate bundle (default: /etc/ssl/certs/ca-certificates.crt)
  --sysctl-conf PATH    Path to sysctl-hardening.conf
  --output-dir DIR      Output directory for rootfs artifacts (default: appliance/out)
  --arch ARCH           Target architecture: x86_64 or aarch64
  --version VER         tachyk OS release version (default: 0.3.0)
  --allow-erofs-only    Allow fallback if mkcomposefs is not installed
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tachyk-bin)       TACHYK_BIN="$2"; shift 2 ;;
    --crun-bin)         CRUN_BIN="$2"; shift 2 ;;
    --init-bin)         INIT_BIN="$2"; shift 2 ;;
    --ca-bundle)        CA_BUNDLE="$2"; shift 2 ;;
    --sysctl-conf)      SYSCTL_CONF="$2"; shift 2 ;;
    --output-dir)       OUTPUT_DIR="$2"; shift 2 ;;
    --arch)             ARCH="$2"; shift 2 ;;
    --version)          VERSION="$2"; shift 2 ;;
    --allow-erofs-only) ALLOW_EROFS_ONLY=1; shift ;;
    -h|--help)          usage; exit 0 ;;
    *)                  echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "${ARCH}" in
  x86_64|amd64)   ARCH="x86_64" ;;
  aarch64|arm64)  ARCH="aarch64" ;;
  *)              echo "error: unsupported architecture: ${ARCH}" >&2; exit 2 ;;
esac

require_file() {
  local label="$1"
  local path="$2"
  if [[ -z "${path}" || ! -f "${path}" ]]; then
    echo "error: missing ${label}: ${path:-<unset>}" >&2
    exit 1
  fi
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required tool not found in PATH: $1" >&2
    exit 1
  fi
}

check_static_binary() {
  local label="$1"
  local bin="$2"
  if command -v readelf >/dev/null 2>&1; then
    if readelf -l "${bin}" 2>/dev/null | grep -q 'INTERP'; then
      echo "warning: ${label} (${bin}) is dynamically linked; a static musl binary is required for a shell-less rootfs" >&2
    fi
  fi
}

require_file "tachyk binary" "${TACHYK_BIN}"
require_file "crun binary" "${CRUN_BIN}"
require_file "CA bundle" "${CA_BUNDLE}"
require_file "sysctl-hardening.conf" "${SYSCTL_CONF}"
require_cmd mkfs.erofs
require_cmd cpio
require_cmd sha256sum

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

# Compile static PID 1 launcher from appliance/init.c if --init-bin was not provided.
if [[ -z "${INIT_BIN}" ]]; then
  INIT_SRC="${SCRIPT_DIR}/init.c"
  require_file "init.c source" "${INIT_SRC}"
  INIT_BIN="${WORK_DIR}/init"
  if command -v musl-gcc >/dev/null 2>&1; then
    musl-gcc -static -O2 -Wall -Wextra -Werror -s "${INIT_SRC}" -o "${INIT_BIN}"
  elif command -v cc >/dev/null 2>&1; then
    cc -static -O2 -Wall -Wextra -Werror -s "${INIT_SRC}" -o "${INIT_BIN}"
  else
    echo "error: neither --init-bin nor a C compiler (musl-gcc/cc) is available" >&2
    exit 1
  fi
else
  require_file "init binary" "${INIT_BIN}"
fi

check_static_binary "init" "${INIT_BIN}"
check_static_binary "tachyk" "${TACHYK_BIN}"
check_static_binary "crun" "${CRUN_BIN}"

mkdir -p "${OUTPUT_DIR}"
STAGE="${WORK_DIR}/rootfs"
mkdir -p \
  "${STAGE}/usr/bin" \
  "${STAGE}/etc/ssl/certs" \
  "${STAGE}/proc" \
  "${STAGE}/sys" \
  "${STAGE}/dev" \
  "${STAGE}/dev/pts" \
  "${STAGE}/run" \
  "${STAGE}/tmp" \
  "${STAGE}/var/lib/tachyk" \
  "${STAGE}/sysroot"

install -m 0755 "${INIT_BIN}" "${STAGE}/init"
install -m 0755 "${TACHYK_BIN}" "${STAGE}/usr/bin/tachyk"
install -m 0755 "${CRUN_BIN}" "${STAGE}/usr/bin/crun"
install -m 0644 "${CA_BUNDLE}" "${STAGE}/etc/ssl/certs/ca-certificates.crt"
install -m 0644 "${SYSCTL_CONF}" "${STAGE}/etc/sysctl-hardening.conf"

OS_RELEASE="${STAGE}/etc/os-release"
cat > "${OS_RELEASE}" <<EOF
NAME="tachyk OS"
ID=tachyk-os
VERSION="${VERSION}"
VERSION_ID="${VERSION}"
PRETTY_NAME="tachyk OS ${VERSION} (${ARCH})"
ANSI_COLOR="0;36"
HOME_URL="https://tachyk.dev"
EOF
chmod 0644 "${OS_RELEASE}"
cp "${OS_RELEASE}" "${OUTPUT_DIR}/os-release"

# Strict zero-bloat audit: guarantee no shell, SSH, or package manager exists.
FORBIDDEN_PATHS=(
  "bin/sh" "bin/bash" "bin/dash" "bin/ash"
  "usr/bin/sh" "usr/bin/bash" "usr/bin/ssh" "usr/sbin/sshd"
  "usr/bin/apt" "usr/bin/apt-get" "usr/bin/dpkg" "sbin/apk"
  "usr/bin/dnf" "usr/bin/yum" "usr/bin/rpm" "usr/bin/pacman"
)
for rel in "${FORBIDDEN_PATHS[@]}"; do
  if [[ -e "${STAGE}/${rel}" || -L "${STAGE}/${rel}" ]]; then
    echo "error: forbidden binary present in appliance rootfs: /${rel}" >&2
    exit 1
  fi
done

# Normalize timestamps for bit-for-bit reproducible archives and images.
find "${STAGE}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

# 1. Build immutable EROFS rootfs image.
EROFS_IMG="${OUTPUT_DIR}/rootfs-${ARCH}.erofs"
rm -f "${EROFS_IMG}"
mkfs.erofs \
  -zlz4hc,9 \
  -T "${SOURCE_DATE_EPOCH}" \
  --all-root \
  -U "00000000-0000-4000-8000-74616368796b" \
  "${EROFS_IMG}" \
  "${STAGE}"

EROFS_SHA256="$(sha256sum "${EROFS_IMG}" | awk '{print $1}')"
printf '%s  %s\n' "${EROFS_SHA256}" "$(basename "${EROFS_IMG}")" > "${EROFS_IMG}.sha256"

# 2. Build composefs metadata EROFS + content-addressed object store and compute fs-verity root digest.
COMPOSEFS_IMG="${OUTPUT_DIR}/composefs-${ARCH}.erofs"
COMPOSEFS_STORE="${OUTPUT_DIR}/composefs-objects-${ARCH}"
DIGEST_FILE="${OUTPUT_DIR}/composefs.digest"
FSVERITY_MODE="composefs-fsverity"
FSVERITY_DIGEST=""
COMPOSEFS_SHA256=""

if command -v mkcomposefs >/dev/null 2>&1; then
  rm -rf "${COMPOSEFS_IMG}" "${COMPOSEFS_STORE}"
  mkdir -p "${COMPOSEFS_STORE}"
  FSVERITY_DIGEST="$(mkcomposefs \
    --digest-store="${COMPOSEFS_STORE}" \
    --print-digest \
    "${STAGE}" \
    "${COMPOSEFS_IMG}" | tail -n 1 | tr -d '[:space:]')"
  COMPOSEFS_SHA256="$(sha256sum "${COMPOSEFS_IMG}" | awk '{print $1}')"
  printf '%s\n' "${FSVERITY_DIGEST}" > "${DIGEST_FILE}"
elif [[ "${ALLOW_EROFS_ONLY}" == "1" ]]; then
  FSVERITY_MODE="erofs-sha256-fallback"
  FSVERITY_DIGEST="${EROFS_SHA256}"
  printf '%s\n' "${FSVERITY_DIGEST}" > "${DIGEST_FILE}"
  echo "warning: mkcomposefs not found; wrote EROFS SHA-256 fallback digest" >&2
else
  echo "error: mkcomposefs not found in PATH (install composefs or pass --allow-erofs-only)" >&2
  exit 1
fi

# 3. Build deterministic initramfs archive for direct UKI embedding.
INITRD_IMG="${OUTPUT_DIR}/initramfs-${ARCH}.cpio.zst"
CPIO_FLAGS=(-o -H newc --owner=0:0)
if cpio --help 2>&1 | grep -q -- '--reproducible'; then
  CPIO_FLAGS+=(--reproducible)
fi

if command -v zstd >/dev/null 2>&1; then
  (
    cd "${STAGE}"
    find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort | cpio "${CPIO_FLAGS[@]}" --quiet | zstd -19 -T0 --quiet -o "${INITRD_IMG}"
  )
else
  INITRD_IMG="${OUTPUT_DIR}/initramfs-${ARCH}.cpio.gz"
  (
    cd "${STAGE}"
    find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort | cpio "${CPIO_FLAGS[@]}" --quiet | gzip -n -9 > "${INITRD_IMG}"
  )
fi
INITRD_SHA256="$(sha256sum "${INITRD_IMG}" | awk '{print $1}')"
printf '%s  %s\n' "${INITRD_SHA256}" "$(basename "${INITRD_IMG}")" > "${INITRD_IMG}.sha256"

# 4. Write reproducible build manifest JSON.
MANIFEST_FILE="${OUTPUT_DIR}/rootfs-manifest-${ARCH}.json"
INVENTORY="$(cd "${STAGE}" && find . -type f -printf '%P\n' | LC_ALL=C sort)"

if command -v python3 >/dev/null 2>&1; then
  python3 - "${MANIFEST_FILE}" "${VERSION}" "${ARCH}" "${SOURCE_DATE_EPOCH}" \
    "${FSVERITY_MODE}" "${FSVERITY_DIGEST}" "${EROFS_SHA256}" \
    "${COMPOSEFS_SHA256}" "${INITRD_SHA256}" "$(basename "${INITRD_IMG}")" "${INVENTORY}" <<'PY'
import json, sys
(
    out_path, version, arch, epoch, fsverity_mode, fsverity_digest,
    erofs_sha256, composefs_sha256, initrd_sha256, initrd_name, inventory_raw
) = sys.argv[1:12]
doc = {
    "name": "tachyk OS",
    "version": version,
    "arch": arch,
    "source_date_epoch": int(epoch),
    "fsverity_mode": fsverity_mode,
    "fsverity_root_digest": fsverity_digest,
    "artifacts": {
        "rootfs_erofs": {
            "file": f"rootfs-{arch}.erofs",
            "sha256": erofs_sha256,
        },
        "composefs_erofs": {
            "file": f"composefs-{arch}.erofs" if composefs_sha256 else None,
            "sha256": composefs_sha256 or None,
        },
        "initramfs": {
            "file": initrd_name,
            "sha256": initrd_sha256,
        },
    },
    "files": [line for line in inventory_raw.splitlines() if line],
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
PY
fi

echo "tachyk OS rootfs build complete:"
echo "  arch:                 ${ARCH}"
echo "  erofs image:          ${EROFS_IMG} (${EROFS_SHA256})"
echo "  fs-verity digest:     ${FSVERITY_DIGEST} (${FSVERITY_MODE})"
echo "  initramfs:            ${INITRD_IMG} (${INITRD_SHA256})"
echo "  manifest:             ${MANIFEST_FILE}"
