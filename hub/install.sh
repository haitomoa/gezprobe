#!/bin/sh
# gezprobe — установка одной командой (Linux, systemd). Выдаётся приёмником по одноразовой ссылке:
#   curl -fsSL @@PUBLIC@@/i/<код>.sh | sudo sh
set -eu
say() { printf '%s\n' "$*"; }
fail() { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "Нужны права root. Запустите так: curl -fsSL @@PUBLIC@@/i/@@CODE@@.sh | sudo sh"
command -v systemctl >/dev/null 2>&1 || fail "Нужен systemd — на этой системе его нет."
command -v curl >/dev/null 2>&1 || fail "Нужен curl."

say ""
say "  gezprobe — проверка доступности VPN из вашей сети"
say "  Раз в 10 минут проверяет наши серверы и отправляет владельцу короткий отчёт. Ваши файлы не читаются."
say ""

W=$(mktemp -d); trap 'rm -rf "$W"' EXIT INT TERM

say "[1/4] Скачиваю программу…"
want=@@GUARD_SHA256@@
ok=
for src in "https://github.com/@@REPO@@/releases/latest/download/gezprobe-guard" "@@PUBLIC@@/dl/gezprobe-guard"; do
  if curl -fsSL --retry 2 -o "$W/g" "$src" && [ "$(sha256sum "$W/g" | cut -d' ' -f1)" = "$want" ]; then ok=1; break; fi
  say "      источник недоступен или контрольная сумма не совпала — пробую другой"
done
[ -n "$ok" ] || fail "Не удалось скачать программу. Проверьте интернет и запустите команду ещё раз."

say "[2/4] Пользователь и папки…"
systemctl stop gezprobe.service 2>/dev/null || true
id gezprobe >/dev/null 2>&1 || useradd --system --home-dir /var/lib/gezprobe --shell /usr/sbin/nologin gezprobe
install -d -o gezprobe -g gezprobe -m 0750 /var/lib/gezprobe
install -d -m 0755 /usr/local/lib/gezprobe
install -m 0755 "$W/g" /usr/local/lib/gezprobe/gezprobe-guard
printf '%s' '@@CONFIG_B64@@' | base64 -d > "$W/config.toml"
install -o gezprobe -g gezprobe -m 0600 "$W/config.toml" /var/lib/gezprobe/config.toml

say "[3/4] Служба systemd…"
cat > /etc/systemd/system/gezprobe.service <<'UNIT'
[Unit]
Description=gezprobe — проверка доступности VPN (сторож + работник)
After=network-online.target
Wants=network-online.target

[Service]
User=gezprobe
ExecStart=/usr/local/lib/gezprobe/gezprobe-guard run
Restart=always
RestartSec=30
KillMode=control-group
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/gezprobe

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable gezprobe.service >/dev/null 2>&1
systemctl restart gezprobe.service

say "[4/4] Жду первый отчёт (до 3 минут; можно прервать Ctrl+C — всё уже работает)…"
i=0; done=
while [ $i -lt 36 ]; do
  sleep 5; i=$((i+1))
  [ "$(curl -fsS "@@PUBLIC@@/s/@@CODE@@" 2>/dev/null || true)" = ok ] && { done=1; break; }
done
say ""
if [ -n "$done" ]; then say "Готово! Первый отчёт получен. Программа работает в фоне и сама обновляется."
else say "Установлено. Первый отчёт придёт в течение 15 минут. Журнал: journalctl -u gezprobe -f"; fi
say "Удалить: curl -fsSL @@PUBLIC@@/u.sh | sudo sh"
