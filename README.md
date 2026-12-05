# gezprobe

Небольшая программа, которая раз в несколько минут проверяет из домашней сети, реально ли работают
VPN-входы (VLESS/XHTTP/Reality, Hysteria2 — через [Xray-core](https://github.com/XTLS/Xray-core); TLS-входы MTProto),
и отправляет результат владельцу. Сама обновляется, сама откатывается, если обновление сломалось.

- `gezprobe-guard` — служба (Windows) / юнит systemd (Linux): держит работника, ставит подписанные обновления.
- `gezprobe` — работник: проверки и отчёты.
- Обновления и настройки принимаются только с подписью ключа владельца (ed25519, ключ вшит в программу).

Устройство и формат документов — [ARCHITECTURE.md](ARCHITECTURE.md).

## Установка

Владелец выдаёт архив с `config.toml` (в нём ссылка на служебную подписку и токен пробы).

- **Windows**: распаковать, двойной щелчок по `install.cmd`, согласиться на запрос прав администратора.
- **Linux**: `sudo sh install.sh`.

Удаление: Windows — `C:\ProgramData\gezprobe\gezprobe-guard.exe uninstall` (от администратора) и удалить папку;
Linux — `systemctl disable --now gezprobe; rm -rf /var/lib/gezprobe /usr/local/lib/gezprobe /etc/systemd/system/gezprobe.service`.

Лицензия: MIT. Xray-core распространяется под MPL-2.0.
