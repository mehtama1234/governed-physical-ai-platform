#!/usr/bin/env sh
# One-line fail-closed installer for the standalone gpai-oif-verify binary (zero Python, zero Go).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/mehtama1234/governed-physical-ai-platform/main/scripts/install_verifier.sh | sh
#   curl -fsSL ... | GPAI_VERSION=v24.0.0 INSTALL_DIR=/usr/local/bin sh
set -eu

VERSION="${GPAI_VERSION:-v105.0.0}"
INSTALL_DIR="${INSTALL_DIR:-${HOME}/.local/bin}"
REPO="mehtama1234/governed-physical-ai-platform"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

EXT=""
case "$OS" in
  linux|darwin) ;;
  mingw*|msys*|cygwin*) OS="windows"; EXT=".exe" ;;
  *) echo "Unsupported OS: $OS" >&2; exit 1 ;;
esac

ASSET="gpai-oif-verify-${OS}-${ARCH}${EXT}"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET} (${VERSION})..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(grep "  ${ASSET}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
else
  echo "ERROR: sha256sum or shasum is required for fail-closed verification" >&2
  exit 1
fi

if [ -z "$EXPECTED_SHA" ] || [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "ERROR: SHA-256 verification failed for ${ASSET} (expected=${EXPECTED_SHA}, actual=${ACTUAL_SHA})" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
cp "${TMP_DIR}/${ASSET}" "${INSTALL_DIR}/gpai-oif-verify${EXT}"
chmod +x "${INSTALL_DIR}/gpai-oif-verify${EXT}"
echo "Installed ${INSTALL_DIR}/gpai-oif-verify${EXT} (SHA-256 verified: ${ACTUAL_SHA})"
