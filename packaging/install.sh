#!/bin/sh
# Install tachyk from GitHub Releases with Cosign keyless verification on by default.
#
# Recommended (signed release asset, pinned to a release tag):
#   curl -fsSL -o install.sh https://github.com/tachyk/tachyk/releases/download/v0.5.1/install.sh
#   curl -fsSL -o install.sh.sigstore.json https://github.com/tachyk/tachyk/releases/download/v0.5.1/install.sh.sigstore.json
#   cosign verify-blob \
#     --bundle install.sh.sigstore.json \
#     --certificate-identity-regexp '^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v0\.5\.1$' \
#     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
#     install.sh
#   sh install.sh --version v0.5.1
#
# The script verifies the Cosign keyless bundle of SHA256SUMS (SHA256SUMS-darwin
# on macOS) pinned to the tachyk/tachyk release workflow and the requested release tag, then checks
# the downloaded tarball against that verified checksum manifest.
#
# Pass --sha256-only (or set TACHYK_SHA256_ONLY=1) only if cosign cannot be
# installed; this disables signature verification and prints a warning.
#
# Environment (used when the matching flag is omitted):
#   TACHYK_VERSION       release tag (default: v0.5.1), or "latest"
#   TACHYK_INSTALL_DIR   installation directory
#   TACHYK_SHA256_ONLY   set to 1 to opt out of Cosign verification (not recommended)

set -eu

DEFAULT_VERSION="v0.5.1"
VERSION="${TACHYK_VERSION:-$DEFAULT_VERSION}"
INSTALL_DIR="${TACHYK_INSTALL_DIR:-}"
VERIFY_COSIGN=1
if [ "${TACHYK_SHA256_ONLY:-0}" = "1" ]; then
	VERIFY_COSIGN=0
fi
REPO="tachyk/tachyk"
OIDC_ISSUER="https://token.actions.githubusercontent.com"

usage() {
	cat <<EOF
usage: install.sh [--version <tag|latest>] [--install-dir <dir>] [--sha256-only]

  --version <tag>       Release tag to install, for example v0.5.1 (default: v0.5.1)
  --verify-cosign       Verify the Cosign bundle of the checksum file (enabled by default)
  --sha256-only         Skip Cosign signature verification and verify SHA-256 only (prints warning)
  --install-dir <dir>   Directory for the tachyk binary
  -h, --help            Show this help
EOF
}

err() {
	echo "install.sh: $*" >&2
	exit 1
}

need() {
	command -v "$1" >/dev/null 2>&1 || err "missing required command: $1"
}

require_cosign() {
	if ! command -v cosign >/dev/null 2>&1; then
		cat >&2 <<'EOF'
install.sh: Cosign signature verification is enabled by default, but 'cosign' is not installed on PATH.

Install cosign and re-run:
  - macOS / Homebrew: brew install cosign
  - Linux / Go / packages: https://docs.sigstore.dev/cosign/system_config/installation/

To opt out of Cosign verification and verify SHA-256 checksums only (not recommended), re-run with:
  sh install.sh --sha256-only
  (or set TACHYK_SHA256_ONLY=1)
EOF
		exit 1
	fi
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--version)
		[ "$#" -ge 2 ] || err "--version requires a value"
		VERSION="$2"
		shift 2
		;;
	--version=*)
		VERSION="${1#--version=}"
		shift
		;;
	--verify-cosign)
		VERIFY_COSIGN=1
		shift
		;;
	--sha256-only)
		VERIFY_COSIGN=0
		shift
		;;
	--install-dir)
		[ "$#" -ge 2 ] || err "--install-dir requires a value"
		INSTALL_DIR="$2"
		shift 2
		;;
	--install-dir=*)
		INSTALL_DIR="${1#--install-dir=}"
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		err "unknown argument: $1"
		;;
	esac
done

need curl
need tar
need uname
need mktemp

if [ "$VERIFY_COSIGN" -eq 1 ]; then
	require_cosign
else
	echo "install.sh: WARNING: Cosign signature verification is disabled (--sha256-only / TACHYK_SHA256_ONLY=1); verifying SHA-256 checksum only." >&2
fi

case "$(uname -s)" in
Linux) OS=linux ;;
Darwin) OS=darwin ;;
*) err "unsupported OS: $(uname -s) (supported: Linux, Darwin)" ;;
esac

case "$(uname -m)" in
x86_64 | amd64) ARCH=x86_64 ;;
aarch64 | arm64) ARCH=aarch64 ;;
*) err "unsupported architecture: $(uname -m)" ;;
esac

if [ "$OS" = "darwin" ]; then
	SUMS="SHA256SUMS-darwin"
else
	SUMS="SHA256SUMS"
fi

sha256_file() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1"
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1"
	else
		err "need sha256sum or shasum"
	fi
}

download() {
	curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1" || err "download failed: $1"
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
trap 'exit 1' INT TERM

if [ "$VERSION" = "latest" ]; then
	download "https://api.github.com/repos/${REPO}/releases/latest" "$TMP/latest.json"
	VERSION=$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$TMP/latest.json" | head -n 1)
	[ -n "$VERSION" ] || err "could not determine the latest release"
fi

case "$VERSION" in
v*) ;;
*) VERSION="v${VERSION}" ;;
esac

case "$VERSION" in
*[!A-Za-z0-9._-]*) err "invalid version: $VERSION" ;;
esac

VERSION_REGEXP=$(printf '%s' "$VERSION" | sed 's/\./\\./g')
IDENTITY_REGEXP="^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/$VERSION_REGEXP$"

if [ -z "$INSTALL_DIR" ]; then
	if [ "$(id -u)" -eq 0 ]; then
		INSTALL_DIR=/usr/local/bin
	else
		INSTALL_DIR="$HOME/.local/bin"
	fi
fi

NAME="tachyk-${VERSION}-${OS}-${ARCH}"
BASE="https://github.com/${REPO}/releases/download/${VERSION}"

echo "downloading ${NAME}.tar.gz"
download "${BASE}/${NAME}.tar.gz" "$TMP/${NAME}.tar.gz"
download "${BASE}/${SUMS}" "$TMP/${SUMS}"

if [ "$VERIFY_COSIGN" -eq 1 ]; then
	download "${BASE}/${SUMS}.sigstore.json" "$TMP/${SUMS}.sigstore.json"
	cosign verify-blob \
		--bundle "$TMP/${SUMS}.sigstore.json" \
		--certificate-identity-regexp "$IDENTITY_REGEXP" \
		--certificate-oidc-issuer "$OIDC_ISSUER" \
		"$TMP/${SUMS}" >/dev/null \
		|| err "Cosign verification failed for ${SUMS}"
	echo "Cosign signature verified for ${SUMS}"
fi

lookup_expected() {
	awk -v file="${NAME}.tar.gz" '
		NF >= 2 && ($2 == file || $2 == "./" file || $2 == "*" file || $2 == "*./" file) { print $1; exit }
	' "$1"
}

EXPECTED=$(lookup_expected "$TMP/${SUMS}")
# Fall back to the other checksum file when this one has no entry for the tarball.
if [ -z "$EXPECTED" ]; then
	if [ "$SUMS" = "SHA256SUMS" ]; then
		OTHER_SUMS="SHA256SUMS-darwin"
	else
		OTHER_SUMS="SHA256SUMS"
	fi
	if curl -fsSL --proto '=https' --tlsv1.2 -o "$TMP/${OTHER_SUMS}" "${BASE}/${OTHER_SUMS}" 2>/dev/null; then
		EXPECTED=$(lookup_expected "$TMP/${OTHER_SUMS}")
		if [ -n "$EXPECTED" ]; then
			SUMS="$OTHER_SUMS"
			if [ "$VERIFY_COSIGN" -eq 1 ]; then
				download "${BASE}/${SUMS}.sigstore.json" "$TMP/${SUMS}.sigstore.json"
				cosign verify-blob \
					--bundle "$TMP/${SUMS}.sigstore.json" \
					--certificate-identity-regexp "$IDENTITY_REGEXP" \
					--certificate-oidc-issuer "$OIDC_ISSUER" \
					"$TMP/${SUMS}" >/dev/null \
					|| err "Cosign verification failed for ${SUMS}"
				echo "Cosign signature verified for ${SUMS}"
			fi
		fi
	fi
fi
[ -n "$EXPECTED" ] || err "${SUMS} has no entry for ${NAME}.tar.gz"

ACTUAL=$(sha256_file "$TMP/${NAME}.tar.gz")
ACTUAL=${ACTUAL%% *}
[ "$ACTUAL" = "$EXPECTED" ] || err "checksum verification failed for ${NAME}.tar.gz"

tar -xzf "$TMP/${NAME}.tar.gz" -C "$TMP"
[ -f "$TMP/${NAME}/tachyk" ] || err "archive does not contain ${NAME}/tachyk"

mkdir -p "$INSTALL_DIR"
if command -v install >/dev/null 2>&1; then
	install -m 0755 "$TMP/${NAME}/tachyk" "$INSTALL_DIR/tachyk"
else
	cp "$TMP/${NAME}/tachyk" "$INSTALL_DIR/tachyk"
	chmod 0755 "$INSTALL_DIR/tachyk"
fi

echo "installed tachyk ${VERSION} to ${INSTALL_DIR}/tachyk"
case ":$PATH:" in
*":${INSTALL_DIR}:"*) ;;
*) echo "note: ${INSTALL_DIR} is not in PATH" ;;
esac
