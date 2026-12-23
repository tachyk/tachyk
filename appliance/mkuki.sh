#!/usr/bin/env bash
# Assemble and optionally sign the tachyk OS Unified Kernel Image (UKI)
# as a single UEFI PE executable (tachyk-os-<arch>.efi), and emit a
# TPM 2.0 PCR 7/11 measurement manifest JSON.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

KERNEL_IMG="${KERNEL_IMG:-}"
INITRD_IMG="${INITRD_IMG:-}"
OS_RELEASE="${OS_RELEASE:-}"
KERNEL_UNAME="${KERNEL_UNAME:-6.12.0-tachyk}"
COMPOSEFS_DIGEST="${COMPOSEFS_DIGEST:-}"
EXTRA_CMDLINE="${EXTRA_CMDLINE:-}"
ARCH="${ARCH:-$(uname -m)}"
OUTPUT_DIR="${OUTPUT_DIR:-${SCRIPT_DIR}/out}"
SBSIGN_KEY="${SBSIGN_KEY:-}"
SBSIGN_CERT="${SBSIGN_CERT:-}"
EFI_STUB="${EFI_STUB:-}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"

export SOURCE_DATE_EPOCH
export TZ=UTC
export LC_ALL=C

BASE_CMDLINE="ro quiet lockdown=confidentiality lsm=landlock,lockdown,yama,integrity,bpf init=/init console=ttyS0,115200"

usage() {
  cat <<'EOF'
Usage: mkuki.sh [options]

Options:
  --kernel PATH            Path to Linux 6.12+ kernel image (vmlinuz / Image) (required)
  --initrd PATH            Path to initramfs archive (required)
  --os-release PATH        Path to os-release file (default: <output-dir>/os-release)
  --uname STRING           Kernel release string for .uname section (default: 6.12.0-tachyk)
  --composefs-digest HEX   fs-verity root digest (auto-read from <output-dir>/composefs.digest)
  --extra-cmdline STRING   Additional kernel command-line arguments
  --arch ARCH              Target architecture: x86_64 or aarch64
  --output-dir DIR         Output directory (default: appliance/out)
  --sign-key PATH          Secure Boot PE signing private key (PEM)
  --sign-cert PATH         Secure Boot PE signing certificate (PEM)
  --efi-stub PATH          Explicit systemd-boot EFI stub path (for objcopy fallback)
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --kernel)           KERNEL_IMG="$2"; shift 2 ;;
    --initrd)           INITRD_IMG="$2"; shift 2 ;;
    --os-release)       OS_RELEASE="$2"; shift 2 ;;
    --uname)            KERNEL_UNAME="$2"; shift 2 ;;
    --composefs-digest) COMPOSEFS_DIGEST="$2"; shift 2 ;;
    --extra-cmdline)    EXTRA_CMDLINE="$2"; shift 2 ;;
    --arch)             ARCH="$2"; shift 2 ;;
    --output-dir)       OUTPUT_DIR="$2"; shift 2 ;;
    --sign-key)         SBSIGN_KEY="$2"; shift 2 ;;
    --sign-cert)        SBSIGN_CERT="$2"; shift 2 ;;
    --efi-stub)         EFI_STUB="$2"; shift 2 ;;
    -h|--help)          usage; exit 0 ;;
    *)                  echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "${ARCH}" in
  x86_64|amd64)
    ARCH="x86_64"
    STUB_NAME="linuxx64.efi.stub"
    ;;
  aarch64|arm64)
    ARCH="aarch64"
    STUB_NAME="linuxaa64.efi.stub"
    ;;
  *)
    echo "error: unsupported architecture: ${ARCH}" >&2
    exit 2
    ;;
esac

if [[ -z "${KERNEL_IMG}" || ! -f "${KERNEL_IMG}" ]]; then
  echo "error: missing kernel image: ${KERNEL_IMG:-<unset>}" >&2
  exit 1
fi
if [[ -z "${INITRD_IMG}" || ! -f "${INITRD_IMG}" ]]; then
  echo "error: missing initrd image: ${INITRD_IMG:-<unset>}" >&2
  exit 1
fi

mkdir -p "${OUTPUT_DIR}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

if [[ -z "${OS_RELEASE}" ]]; then
  if [[ -f "${OUTPUT_DIR}/os-release" ]]; then
    OS_RELEASE="${OUTPUT_DIR}/os-release"
  else
    OS_RELEASE="${WORK_DIR}/os-release"
    cat > "${OS_RELEASE}" <<EOF
NAME="tachyk OS"
ID=tachyk-os
VERSION="0.3.0"
VERSION_ID="0.3.0"
PRETTY_NAME="tachyk OS 0.3.0 (${ARCH})"
EOF
  fi
fi

if [[ -z "${COMPOSEFS_DIGEST}" ]]; then
  if [[ -f "${OUTPUT_DIR}/composefs.digest" ]]; then
    COMPOSEFS_DIGEST="$(tr -d '[:space:]' < "${OUTPUT_DIR}/composefs.digest")"
  elif [[ -f "$(dirname "${INITRD_IMG}")/composefs.digest" ]]; then
    COMPOSEFS_DIGEST="$(tr -d '[:space:]' < "$(dirname "${INITRD_IMG}")/composefs.digest")"
  fi
fi

FULL_CMDLINE="${BASE_CMDLINE}"
if [[ -n "${COMPOSEFS_DIGEST}" ]]; then
  FULL_CMDLINE="${FULL_CMDLINE} composefs.digest=${COMPOSEFS_DIGEST}"
fi
if [[ -n "${EXTRA_CMDLINE}" ]]; then
  FULL_CMDLINE="${FULL_CMDLINE} ${EXTRA_CMDLINE}"
fi

CMDLINE_FILE="${WORK_DIR}/cmdline.txt"
UNAME_FILE="${WORK_DIR}/uname.txt"
printf '%s' "${FULL_CMDLINE}" > "${CMDLINE_FILE}"
printf '%s' "${KERNEL_UNAME}" > "${UNAME_FILE}"

UKI_UNSIGNED="${WORK_DIR}/tachyk-os-${ARCH}.unsigned.efi"
UKI_FINAL="${OUTPUT_DIR}/tachyk-os-${ARCH}.efi"
BUILD_BACKEND=""

find_efi_stub() {
  if [[ -n "${EFI_STUB}" && -f "${EFI_STUB}" ]]; then
    printf '%s' "${EFI_STUB}"
    return 0
  fi
  local candidates=(
    "/usr/lib/systemd/boot/efi/${STUB_NAME}"
    "/lib/systemd/boot/efi/${STUB_NAME}"
    "/usr/libexec/systemd/boot/efi/${STUB_NAME}"
  )
  for c in "${candidates[@]}"; do
    if [[ -f "${c}" ]]; then
      printf '%s' "${c}"
      return 0
    fi
  done
  return 1
}

if command -v ukify >/dev/null 2>&1; then
  BUILD_BACKEND="systemd-ukify"
  UKIFY_ARGS=(
    build
    --linux="${KERNEL_IMG}"
    --initrd="${INITRD_IMG}"
    --cmdline="@${CMDLINE_FILE}"
    --os-release="@${OS_RELEASE}"
    --uname="${KERNEL_UNAME}"
    --output="${UKI_UNSIGNED}"
  )
  if [[ -n "${EFI_STUB}" ]]; then
    UKIFY_ARGS+=(--stub="${EFI_STUB}")
  fi
  ukify "${UKIFY_ARGS[@]}"
elif command -v objcopy >/dev/null 2>&1; then
  BUILD_BACKEND="objcopy"
  STUB_PATH="$(find_efi_stub)" || {
    echo "error: systemd-boot EFI stub (${STUB_NAME}) not found; install systemd-boot-efi or pass --efi-stub" >&2
    exit 1
  }

  # Compute page-aligned VMA offsets after the last section of the EFI stub.
  align_up() {
    local val="$1"
    local align=4096
    echo $(( (val + align - 1) / align * align ))
  }
  file_size() {
    stat -c '%s' "$1"
  }

  STUB_END="$(objdump -h "${STUB_PATH}" | awk 'NF==7 && $2 ~ /^\./ { end = strtonum("0x"$4) + strtonum("0x"$3); if (end > max) max = end } END { print max }')"
  OFF_OSREL="$(align_up "${STUB_END}")"
  OFF_CMDLINE="$(align_up $(( OFF_OSREL + $(file_size "${OS_RELEASE}") )))"
  OFF_UNAME="$(align_up $(( OFF_CMDLINE + $(file_size "${CMDLINE_FILE}") )))"
  OFF_LINUX="$(align_up $(( OFF_UNAME + $(file_size "${UNAME_FILE}") )))"
  OFF_INITRD="$(align_up $(( OFF_LINUX + $(file_size "${KERNEL_IMG}") )))"

  objcopy \
    --add-section ".osrel=${OS_RELEASE}"     --change-section-vma ".osrel=$(printf '0x%x' "${OFF_OSREL}")" \
    --add-section ".cmdline=${CMDLINE_FILE}" --change-section-vma ".cmdline=$(printf '0x%x' "${OFF_CMDLINE}")" \
    --add-section ".uname=${UNAME_FILE}"     --change-section-vma ".uname=$(printf '0x%x' "${OFF_UNAME}")" \
    --add-section ".linux=${KERNEL_IMG}"     --change-section-vma ".linux=$(printf '0x%x' "${OFF_LINUX}")" \
    --add-section ".initrd=${INITRD_IMG}"    --change-section-vma ".initrd=$(printf '0x%x' "${OFF_INITRD}")" \
    "${STUB_PATH}" "${UKI_UNSIGNED}"
else
  echo "error: neither ukify nor objcopy is available in PATH" >&2
  exit 1
fi

SIGNED=false
CERT_FINGERPRINT=""
CERT_SUBJECT=""

if [[ -n "${SBSIGN_KEY}" || -n "${SBSIGN_CERT}" ]]; then
  if [[ ! -f "${SBSIGN_KEY}" || ! -f "${SBSIGN_CERT}" ]]; then
    echo "error: both --sign-key and --sign-cert must exist when signing" >&2
    exit 1
  fi
  if ! command -v sbsign >/dev/null 2>&1; then
    echo "error: sbsign not found in PATH (install sbsigntool)" >&2
    exit 1
  fi
  sbsign --key "${SBSIGN_KEY}" --cert "${SBSIGN_CERT}" --output "${UKI_FINAL}" "${UKI_UNSIGNED}"
  SIGNED=true
  if command -v sbverify >/dev/null 2>&1; then
    sbverify --cert "${SBSIGN_CERT}" "${UKI_FINAL}"
  fi
  if command -v openssl >/dev/null 2>&1; then
    CERT_FINGERPRINT="$(openssl x509 -in "${SBSIGN_CERT}" -noout -fingerprint -sha256 | cut -d= -f2)"
    CERT_SUBJECT="$(openssl x509 -in "${SBSIGN_CERT}" -noout -subject | sed 's/^subject=//')"
  fi
else
  cp "${UKI_UNSIGNED}" "${UKI_FINAL}"
fi

UKI_SHA256="$(sha256sum "${UKI_FINAL}" | awk '{print $1}')"
printf '%s  %s\n' "${UKI_SHA256}" "$(basename "${UKI_FINAL}")" > "${UKI_FINAL}.sha256"

# Emit TPM 2.0 PCR 7 / PCR 11 measurement manifest JSON.
PCR_MANIFEST="${OUTPUT_DIR}/tachyk-os-${ARCH}.pcr-manifest.json"
if command -v python3 >/dev/null 2>&1; then
  python3 - "${PCR_MANIFEST}" "${ARCH}" "${BUILD_BACKEND}" "${UKI_FINAL}" "${UKI_SHA256}" \
    "${KERNEL_IMG}" "${OS_RELEASE}" "${CMDLINE_FILE}" "${INITRD_IMG}" "${UNAME_FILE}" \
    "${FULL_CMDLINE}" "${COMPOSEFS_DIGEST}" "${SIGNED}" "${CERT_FINGERPRINT}" "${CERT_SUBJECT}" <<'PY'
import hashlib, json, os, sys

(
    out_path, arch, backend, uki_path, uki_sha256,
    linux_path, osrel_path, cmdline_path, initrd_path, uname_path,
    cmdline_str, composefs_digest, signed_str, cert_fp, cert_subj
) = sys.argv[1:16]

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.digest()

# systemd-stub measures UKI PE sections into TPM2 PCR 11 in canonical order.
# Each section extends PCR 11 first with the NUL-terminated section name, then with section bytes.
sections_order = [
    (".linux", linux_path),
    (".osrel", osrel_path),
    (".cmdline", cmdline_path),
    (".initrd", initrd_path),
    (".uname", uname_path),
]

pcr11 = bytes(32)
section_records = {}
for name, path in sections_order:
    name_digest = hashlib.sha256(name.encode("ascii") + b"\x00").digest()
    pcr11 = hashlib.sha256(pcr11 + name_digest).digest()
    sec_digest = sha256_file(path)
    pcr11 = hashlib.sha256(pcr11 + sec_digest).digest()
    section_records[name] = {
        "size_bytes": os.path.getsize(path),
        "sha256": sec_digest.hex(),
    }

doc = {
    "schema": "tachyk.os.tpm2-pcr-manifest/v1",
    "arch": arch,
    "builder": backend,
    "uki": {
        "file": os.path.basename(uki_path),
        "size_bytes": os.path.getsize(uki_path),
        "sha256": uki_sha256,
        "signed": signed_str == "true",
    },
    "cmdline": cmdline_str,
    "composefs_fsverity_digest": composefs_digest or None,
    "pcr_measurements": {
        "pcr7": {
            "description": "UEFI Secure Boot policy state (PK, KEK, db, dbx, SecureBoot=1)",
            "secure_boot_signed": signed_str == "true",
            "db_signer_sha256": cert_fp or None,
            "db_signer_subject": cert_subj or None,
        },
        "pcr11": {
            "description": "systemd-stub Unified Kernel Image section measurements (SHA-256 bank)",
            "algorithm": "sha256",
            "expected_digest": pcr11.hex(),
            "sections": section_records,
        },
    },
}

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
PY
fi

echo "tachyk OS UKI build complete:"
echo "  backend:      ${BUILD_BACKEND}"
echo "  uki image:    ${UKI_FINAL} (${UKI_SHA256})"
echo "  signed:       ${SIGNED}"
echo "  pcr manifest: ${PCR_MANIFEST}"
