#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: this installer is for macOS only." >&2
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *)
    echo "Error: unsupported macOS architecture: $ARCH_RAW" >&2
    exit 1
    ;;
esac

ASSET="blackcloud-desktop-darwin-${ARCH}.zip"
URL="https://github.com/shabane/blackCloud-desktop/releases/latest/download/${ASSET}"
TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

echo "==> Downloading BlackCloud for macOS (${ARCH})..."
curl -fL --progress-bar "$URL" -o "${TMP_DIR}/${ASSET}"

echo "==> Extracting ${ASSET}..."
ditto -x -k "${TMP_DIR}/${ASSET}" "${TMP_DIR}/extract"

APP_SRC="$(find "${TMP_DIR}/extract" -maxdepth 2 -name "blackCloud.app" -type d | head -n 1)"
if [[ -z "$APP_SRC" ]]; then
  echo "Error: blackCloud.app not found inside archive." >&2
  exit 1
fi

# Stop running instance cleanly before replacing bundle
pkill -x blackCloud 2>/dev/null || true
sleep 1

DEST="/Applications/blackCloud.app"
echo "==> Installing to ${DEST}..."
if [[ -w "/Applications" ]]; then
  rm -rf "$DEST"
  ditto "$APP_SRC" "$DEST"
  xattr -cr "$DEST" 2>/dev/null || true
else
  sudo rm -rf "$DEST"
  sudo ditto "$APP_SRC" "$DEST"
  sudo xattr -cr "$DEST" 2>/dev/null || true
fi

echo "==> Launching BlackCloud..."
open "$DEST"
echo "Done! BlackCloud has been installed and launched."
