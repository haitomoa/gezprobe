#!/bin/sh
# Установка gezprobe на Linux (systemd). Запуск: sudo sh install.sh  — рядом должен лежать config.toml,
# и gezprobe-guard (или будет скачан из последнего релиза).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${GEZPROBE_REPO:-haitomoa/gezprobe}
[ "$(id -u)" = 0 ] || { echo "нужен root: sudo sh $0"; exit 1; }
[ -f "$HERE/config.toml" ] || { echo "нет config.toml рядом со скриптом"; exit 1; }
id gezprobe >/dev/null 2>&1 || useradd --system --home-dir /var/lib/gezprobe --shell /usr/sbin/nologin gezprobe
install -d -o gezprobe -g gezprobe -m 0750 /var/lib/gezprobe
install -o gezprobe -g gezprobe -m 0600 "$HERE/config.toml" /var/lib/gezprobe/config.toml
G="$HERE/gezprobe-guard"
if [ ! -f "$G" ]; then
  G=/tmp/gezprobe-guard.$$
  curl -fsSL -o "$G" "https://github.com/$REPO/releases/latest/download/gezprobe-guard"
fi
install -d /usr/local/lib/gezprobe
install -m 0755 "$G" /usr/local/lib/gezprobe/gezprobe-guard
cat > /etc/systemd/system/gezprobe.service <<UNIT
[Unit]
Description=gezprobe — проверка доступности VPN (сторож + работник)
After=network-online.target
Wants=network-online.target

[Service]
User=gezprobe
ExecStart=/usr/local/lib/gezprobe/gezprobe-guard run
Restart=always
RestartSec=30
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/gezprobe

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now gezprobe.service
echo "gezprobe установлен. Журнал: journalctl -u gezprobe -f ; файлы: /var/lib/gezprobe"
