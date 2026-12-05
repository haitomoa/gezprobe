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
mkdir -p "$W/guard"; mv "$W/raw/gezprobe-guard" "$W/raw/gezprobe-guard.exe" "$W/guard/"
# версия внутри работника обязана совпасть с тегом — иначе отметка healthy-<версия> не сойдётся и всё откатится
got=$(chmod +x "$W/dist/x86_64-linux/gezprobe" && "$W/dist/x86_64-linux/gezprobe" --version)
[ "$got" = "${TAG#v}" ] || { echo "работник сообщает версию $got, тег $TAG — не публикую"; exit 1; }
echo "== Подписываю релиз $TAG. Файлы (sha256):"
( cd "$W" && sha256sum dist/*/* guard/* )
echo "Проверка CI: https://github.com/$REPO/actions"
read -r -p "Подписать и опубликовать? [y/N] " yn </dev/tty
[ "$yn" = y ] || { echo "отменено"; exit 1; }
python3 "$HERE/make_release.py" "$W/dist" "${TAG#v}" "$KEY" --bootstrap "$BOOT" --guard-dir "$W/guard" "$@" >/dev/null
gh release upload "$TAG" -R "$REPO" --clobber "$W/dist/flat/release.json"
gh release edit "$TAG" -R "$REPO" --draft=false --latest
mkdir -p "$MIRROR"
cp "$W/dist/flat/"* "$MIRROR/"
cp "$W/raw/"* "$MIRROR/" 2>/dev/null || true
echo "релиз $TAG подписан и опубликован; зеркало: $MIRROR"
