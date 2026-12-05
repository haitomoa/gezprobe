#!/bin/bash
# Подписать и опубликовать релиз, собранный CI (черновик GitHub Release), + обновить зеркало.
#   tools/publish_release.sh v0.1.0 <bootstrap.json> [--min-guard X.Y.Z]
# Ключ: ~/.secrets/gezprobe-ed25519.pem. Зеркало: ~/gezprobe-hub/static/dl/ (https://probe.<домен>/dl/).
set -euo pipefail
TAG=$1; BOOT=$2; shift 2
REPO=${GEZPROBE_REPO:-haitomoa/gezprobe}
KEY=${GEZPROBE_KEY:-$HOME/.secrets/gezprobe-ed25519.pem}
MIRROR=${GEZPROBE_MIRROR:-$HOME/gezprobe-hub/static/dl}
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
gh release download "$TAG" -R "$REPO" -D "$W/raw"
mkdir -p "$W/dist/x86_64-linux" "$W/dist/x86_64-windows"
mv "$W/raw/gezprobe" "$W/raw/xray" "$W/dist/x86_64-linux/"
mv "$W/raw/gezprobe.exe" "$W/raw/xray.exe" "$W/dist/x86_64-windows/"
python3 "$HERE/make_release.py" "$W/dist" "${TAG#v}" "$KEY" --bootstrap "$BOOT" "$@" >/dev/null
gh release upload "$TAG" -R "$REPO" --clobber "$W/dist/flat/release.json"
gh release edit "$TAG" -R "$REPO" --draft=false --latest
mkdir -p "$MIRROR"
cp "$W/dist/flat/"* "$W/raw/"* "$MIRROR/"
echo "релиз $TAG подписан и опубликован; зеркало: $MIRROR"
