#!/bin/sh
# tachyk installer
#   curl -fsSL https://tachyk.dev/install.sh | sh
# Env: TACHYK_VERSION (default: latest), TACHYK_REPO, TACHYK_INSTALL_DIR
set -eu

REPO="${TACHYK_REPO:-tachyk/tachyk}"
VERSION="${TACHYK_VERSION:-latest}"

err() { echo "install.sh: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || err "missing required command: $1"; }

need curl; need tar; need uname

case "$(uname -s)" in
  Linux)  OS=linux ;;
  Darwin) OS=darwin ;;
  *) err "unsupported OS: $(uname -s) (supported: Linux, Darwin)" ;;
esac

case "$(uname -m)" in
  x86_64|amd64)  ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) err "unsupported architecture: $(uname -m)" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  SHA="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA="shasum -a 256"
else
  err "need sha256sum or shasum"
fi

if [ "$VERSION" = "latest" ]; then
  VERSION=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)
  [ -n "$VERSION" ] || err "could not determine latest release"
fi

if [ -n "${TACHYK_INSTALL_DIR:-}" ]; then DIR="$TACHYK_INSTALL_DIR"
elif [ "$(id -u)" -eq 0 ]; then DIR=/usr/local/bin
else DIR="$HOME/.local/bin"; fi

NAME="tachyk-$VERSION-$OS-$ARCH"
BASE="https://github.com/$REPO/releases/download/$VERSION"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

echo "downloading $NAME.tar.gz"
curl -fsSL -o "$TMP/$NAME.tar.gz" "$BASE/$NAME.tar.gz"
curl -fsSL -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS"

( cd "$TMP" && grep " $NAME.tar.gz\$" SHA256SUMS > sum.txt && [ -s sum.txt ] && $SHA -c sum.txt >/dev/null ) \
  || err "checksum verification failed"

tar -xzf "$TMP/$NAME.tar.gz" -C "$TMP"
mkdir -p "$DIR"
install -m 0755 "$TMP/$NAME/tachyk" "$DIR/tachyk" 2>/dev/null \
  || { cp "$TMP/$NAME/tachyk" "$DIR/tachyk" && chmod 0755 "$DIR/tachyk"; }

echo "installed tachyk $VERSION to $DIR/tachyk"
case ":$PATH:" in *":$DIR:"*) ;; *) echo "note: $DIR is not in PATH" ;; esac
