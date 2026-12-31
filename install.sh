#!/bin/sh
# Install tachyk from GitHub Releases.
#
#   curl -fsSL https://raw.githubusercontent.com/tachyk/tachyk/main/packaging/install.sh | sh
#   sh install.sh --version v0.5.1 --verify-cosign --install-dir /usr/local/bin
#
# The script always checks the downloaded tarball against the release
# SHA256SUMS file (SHA256SUMS-darwin on macOS). --verify-cosign also checks
# the Cosign keyless bundle for that checksum file. The certificate identity
# is pinned to the tachyk/tachyk release workflow.
#
# Environment (used when the matching flag is omitted):
#   TACHYK_VERSION       release tag, or "latest" (default)
#   TACHYK_INSTALL_DIR   installation directory

set -eu

VERSION="${TACHYK_VERSION:-latest}"
INSTALL_DIR="${TACHYK_INSTALL_DIR:-}"
VERIFY_COSIGN=0
REPO="tachyk/tachyk"
IDENTITY_REGEXP='^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v.+$'
OIDC_ISSUER="https://token.actions.githubusercontent.com"

usage() {
	cat <<'EOF'
usage: install.sh [--version <tag>] [--verify-cosign] [--install-dir <dir>]

  --version <tag>       Release tag to install, for example v0.5.1 (default: latest)
  --verify-cosign       Verify the Cosign bundle of the checksum file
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
	need cosign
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
