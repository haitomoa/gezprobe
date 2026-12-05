#!/bin/sh
# gezprobe — удаление (Linux):  curl -fsSL https://probe.gezzolith.com/u.sh | sudo sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Нужны права root: ... | sudo sh"; exit 1; }
systemctl disable --now gezprobe.service 2>/dev/null || true
rm -f /etc/systemd/system/gezprobe.service
systemctl daemon-reload
rm -rf /usr/local/lib/gezprobe /var/lib/gezprobe
id gezprobe >/dev/null 2>&1 && userdel gezprobe 2>/dev/null || true
echo "gezprobe удалён."
