#!/usr/bin/env python3
"""gezprobe hub — приёмник отчётов проб (stdlib + SQLite). Стоит за nginx/Cloudflare.

    gezprobe_hub.py serve                          HTTP на 127.0.0.1:8471 (GEZPROBE_HUB_LISTEN)
    gezprobe_hub.py add-probe <id> [--rotate]      выдать токен новой пробе (печатается один раз)
    gezprobe_hub.py invite <id> < config.toml      приглашение на установку одной командой (48 ч, печатает код)
    gezprobe_hub.py status                         кто жив, кто молчит, последние исходы по хостам
    gezprobe_hub.py history <probe> [часы]         исходы по времени (по часам приёмника)
    gezprobe_hub.py panel-invite                   ссылка привязки passkey к панели /panel (15 минут)
    gezprobe_hub.py panel-keys [rm <id>]           ключи панели; rm — отвязать и выйти везде

Установка одной командой (код из `invite`):
    Windows:  irm https://probe.gezzolith.com/i/<код> | iex
    Linux:    curl -fsSL https://probe.gezzolith.com/i/<код>.sh | sudo sh
Удаление:   irm https://probe.gezzolith.com/u | iex      /  curl -fsSL https://probe.gezzolith.com/u.sh | sudo sh

Данные: GEZPROBE_HUB_DIR (по умолчанию ~/gezprobe-hub): hub.db, probes.json (sha256 токенов), invites.json,
static/ (manifest.json → /m/manifest.json, файлы релиза → /dl/<имя>). Шаблоны установщиков — рядом с этим файлом.
"""
import base64, hashlib, ipaddress, json, os, re, secrets, sqlite3, sys, threading, time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DIR = os.environ.get("GEZPROBE_HUB_DIR", os.path.expanduser("~/gezprobe-hub"))
HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(DIR, "hub.db")
PROBES = os.path.join(DIR, "probes.json")
INVITES = os.path.join(DIR, "invites.json")
STATIC = os.path.join(DIR, "static")
PUBLIC = os.environ.get("GEZPROBE_HUB_PUBLIC", "https://probe.gezzolith.com")
REPO = os.environ.get("GEZPROBE_REPO", "haitomoa/gezprobe")
SILENT_AFTER = 3600
MAX_BODY = 512 * 1024
INVITE_TTL = 48 * 3600
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
CODE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
LOCK = threading.Lock()
_panel = None
OUR_NETS_FILE = os.path.join(DIR, "our-nets.txt")
META_FILE = os.path.join(DIR, "probe-meta.json")


def probe_meta():
    """Пометки проб: {"id": {"abroad": true}} — проба вне РФ, в общий вердикт не входит."""
    try:
        return json.load(open(META_FILE))
    except (FileNotFoundError, ValueError):
        return {}


def our_nets():
    """Адреса наших VPN-выходов: если отчёт пришёл отсюда, ПК пробы ходит в интернет через наш VPN."""
    try:
        lines = open(OUR_NETS_FILE).read().split()
    except FileNotFoundError:
        lines = []
    out = []
    for x in lines:
        try:
            out.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            pass
    return out


def vpn_flag(rep, ip):
    """0 — прямой выход; 1 — проба сама увидела VPN-адаптер; 2 — отчёт пришёл с нашего сервера."""
    net = rep.get("net") if isinstance(rep.get("net"), dict) else {}
    if net.get("vpn"):
        return 1
    try:
        a = ipaddress.ip_address(ip)
        if any(a in n for n in our_nets()):
            return 2
    except ValueError:
        pass
    return 0


def panel():
    """Модуль панели грузится лениво: приёмник отчётов работает, даже если панель сломана."""
    global _panel
    if _panel is None:
        sys.path.insert(0, HERE)
        import panel as p
        _panel = (p, p.Store(DIR, PUBLIC))
    return _panel


PANEL_FILES = {"/panel": ("panel.html", "text/html; charset=utf-8"),
               "/panel/app.js": ("panel.js", "text/javascript; charset=utf-8"),
               "/panel/app.css": ("panel.css", "text/css; charset=utf-8")}
PANEL_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
             "font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


def db():
    c = sqlite3.connect(DB, timeout=30)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, recv INTEGER, ts INTEGER, probe TEXT, ip TEXT,
        version TEXT, platform TEXT, manifest_seq INTEGER, sub_ok INTEGER, sub_err TEXT, body TEXT);
    CREATE TABLE IF NOT EXISTS results(report INTEGER, ts INTEGER, probe TEXT, name TEXT, kind TEXT, proto TEXT,
        entry TEXT, outcome TEXT, kbps INTEGER, series_ok INTEGER, series_n INTEGER, tcp_ms INTEGER, ttfb_ms INTEGER,
        err TEXT);
    CREATE INDEX IF NOT EXISTS r_probe_ts ON results(probe, ts);
    CREATE INDEX IF NOT EXISTS rep_probe_recv ON reports(probe, recv);
    """)
    if "vpn" not in [r[1] for r in c.execute("PRAGMA table_info(reports)")]:
        c.execute("ALTER TABLE reports ADD COLUMN vpn INTEGER DEFAULT 0")
    return c


def load_json(path):
    try:
        return json.load(open(path))
    except (FileNotFoundError, ValueError):
        return {}


def save_json(path, obj):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def probes():
    return load_json(PROBES)


def h(tok):
    return hashlib.sha256(tok.encode()).hexdigest()


def guard_sha(plat):
    """sha256 сторожа из release.json на зеркале (его подписал владелец при публикации)."""
    try:
        env = json.load(open(os.path.join(STATIC, "dl", "release.json")))
        rel = json.loads(base64.b64decode(env["payload"]))
        return rel["guard"][plat]["sha256"]
    except Exception:
        return None


def render(tmpl, **kw):
    s = open(os.path.join(HERE, tmpl), encoding="utf-8").read()
    for k, v in kw.items():
        s = s.replace("@@" + k + "@@", v)
    return s


class H(BaseHTTPRequestHandler):
    server_version = "gezprobe-hub"

    def log_message(self, fmt, *a):
        # коды приглашений в журнал не пишем
        line = re.sub(r"/([is])/[A-Za-z0-9_-]+", r"/\1/<код>", fmt % a)
        sys.stderr.write("%s %s\n" % (self.client_ip(), line))

    def client_ip(self):
        return self.headers.get("CF-Connecting-IP") or self.headers.get("X-Real-IP") or self.client_address[0]

    def reply(self, code, body=b"", ctype="text/plain; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # пробы отличают ответ приёмника от ошибок Cloudflare/сети: виновата версия только при 4xx ОТСЮДА
        self.send_header("X-Gezprobe-Hub", "1")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    # ------------------------------------------------------------ панель

    def session_tok(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["gp_s"].value if "gp_s" in c else None

    def panel_json(self, code, obj, headers=()):
        self.reply(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8", headers)

    def panel_get(self, path):
        if path in PANEL_FILES:
            name, ctype = PANEL_FILES[path]
            with open(os.path.join(HERE, name), "rb") as f:
                body = f.read()
            return self.reply(200, body, ctype,
                              [("Content-Security-Policy", PANEL_CSP), ("X-Content-Type-Options", "nosniff"),
                               ("Referrer-Policy", "no-referrer")])
        p, store = panel()
        if path == "/panel/api/me":
            return self.panel_json(200 if store.session_ok(self.session_tok()) else 401, {"keys": len(store.keys())})
        if path == "/panel/api/data":
            if not store.session_ok(self.session_tok()):
                return self.panel_json(401, {"error": "нужен вход"})
            q = parse_qs(urlparse(self.path).query)
            hours = min(max(int((q.get("hours") or ["24"])[0] or 24), 1), 168)
            c = db()
            try:
                data = p.dashboard_data(c, probes().keys(), hours, probe_meta())
            finally:
                c.close()
            return self.panel_json(200, data)
        self.reply(404)

    def panel_post(self, path):
        p, store = panel()
        if self.headers.get("Origin") != PUBLIC:
            return self.panel_json(403, {"error": "чужой источник запроса"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(min(n, 65536)) or b"{}") if n else {}
        except ValueError:
            return self.panel_json(400, {"error": "кривой запрос"})
        cookie = lambda tok, age: ("Set-Cookie", f"gp_s={tok}; Path=/panel; Max-Age={age}; HttpOnly; Secure; SameSite=Strict")
        try:
            if path == "/panel/api/register/begin":
                if not store.setup_valid(body.get("setup")):
                    return self.panel_json(403, {"error": "Ссылка привязки недействительна или устарела. Получите новую: gezprobe_hub.py panel-invite"})
                return self.panel_json(200, p.register_begin(store))
            if path == "/panel/api/register/finish":
                if not store.setup_valid(body.get("setup"), consume=True):
                    return self.panel_json(403, {"error": "Ссылка привязки недействительна или устарела."})
                name = p.register_finish(store, body)
                return self.panel_json(200, {"name": name}, [cookie(store.new_session(), p.SESSION_TTL)])
            if path == "/panel/api/login/begin":
                return self.panel_json(200, p.login_begin(store))
            if path == "/panel/api/login/finish":
                p.login_finish(store, body)
                return self.panel_json(200, {"ok": True}, [cookie(store.new_session(), p.SESSION_TTL)])
            if path == "/panel/api/logout":
                store.drop_session(self.session_tok())
                return self.panel_json(200, {"ok": True}, [cookie("", 0)])
        except (ValueError, KeyError, TypeError) as e:
            return self.panel_json(400, {"error": f"Вход не удался: {e}"})
        self.reply(404)

    # ------------------------------------------------------------ пробы

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/health":
            return self.reply(200, "ok")
        if path == "/panel" or path.startswith("/panel/"):
            return self.panel_get(path)
        if path in ("/u", "/u.sh"):
            return self.reply(200, render("uninstall.sh" if path.endswith(".sh") else "uninstall.ps1"))
        m = re.fullmatch(r"/i/([A-Za-z0-9_-]+?)(\.sh)?", path)
        if m:
            return self.invite_script(m.group(1), bool(m.group(2)))
        m = re.fullmatch(r"/s/([A-Za-z0-9_-]+)", path)
        if m:
            inv = load_json(INVITES).get(m.group(1))
            return self.reply(200, "ok" if inv and inv.get("used") else "wait")
        for prefix, sub in (("/m/", ""), ("/dl/", "dl")):
            if path.startswith(prefix):
                name = path[len(prefix):]
                if not name or "/" in name or name.startswith("."):
                    return self.reply(404)
                p = os.path.join(STATIC, sub, name)
                if os.path.isfile(p):
                    return self.reply(200, open(p, "rb").read(), "application/octet-stream")
        self.reply(404)

    def invite_script(self, code, sh):
        if not CODE_RE.match(code):
            return self.reply(404)
        inv = load_json(INVITES).get(code)
        if not inv or inv["exp"] < time.time():
            msg = "Ссылка установки недействительна или устарела — попросите новую."
            return self.reply(410, f"echo '{msg}'; exit 1\n" if sh else f"Write-Host '{msg}' -ForegroundColor Red\n")
        if inv.get("used"):
            msg = "Проба по этой ссылке уже установлена и работает. Для переустановки попросите новую ссылку."
            return self.reply(410, f"echo '{msg}'; exit 1\n" if sh else f"Write-Host '{msg}' -ForegroundColor Yellow\n")
        plat = "x86_64-linux" if sh else "x86_64-windows"
        sha = guard_sha(plat)
        if not sha:
            return self.reply(503, "echo 'приёмник: нет release.json'; exit 1\n")
        cfg_b64 = base64.b64encode(inv["config"].encode()).decode()
        s = render("install.sh" if sh else "install.ps1", CODE=code, CONFIG_B64=cfg_b64, GUARD_SHA256=sha,
                   PUBLIC=PUBLIC, REPO=REPO, PROBE_ID=inv["probe"])
        self.reply(200, s)

    def do_POST(self):
        if self.path.startswith("/panel/api/"):
            return self.panel_post(self.path.split("?")[0])
        if self.path != "/r":
            return self.reply(404)
        auth = self.headers.get("Authorization", "")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self.reply(400)
        if n <= 0 or n > MAX_BODY:
            return self.reply(413)
        raw = self.rfile.read(n)
        try:
            rep = json.loads(raw)
            pid = str(rep["probe_id"])
            sub = rep.get("sub") if isinstance(rep.get("sub"), dict) else {}
            results = [r for r in rep.get("results") or [] if isinstance(r, dict)]
        except Exception:
            return self.reply(400)
        want = probes().get(pid)
        if not want or not auth.startswith("Bearer ") or not secrets.compare_digest(h(auth[7:]), want):
            return self.reply(403)
        now = int(time.time())
        ip = self.client_ip()
        c = db()
        with c:
            cur = c.execute(
                "INSERT INTO reports(recv,ts,probe,ip,version,platform,manifest_seq,sub_ok,sub_err,body,vpn) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (now, rep.get("ts"), pid, ip, rep.get("version"), rep.get("platform"),
                 rep.get("manifest_seq"), int(bool(sub.get("ok"))), sub.get("err"), raw.decode("utf-8", "replace"),
                 vpn_flag(rep, ip)))
            for r in results:
                c.execute("INSERT INTO results VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (cur.lastrowid, now, pid, r.get("name"), r.get("kind"), r.get("proto"), r.get("entry"),
                           r.get("outcome"), r.get("kbps"), r.get("series_ok"), r.get("series_n"), r.get("tcp_ms"),
                           r.get("ttfb_ms"), r.get("err")))
        c.close()
        mark_invites_used(pid)
        self.reply(204)


def mark_invites_used(pid):
    """Первый отчёт пробы гасит её приглашения и стирает из них секреты."""
    with LOCK:
        inv = load_json(INVITES)
        changed = False
        for code, v in list(inv.items()):
            if v["exp"] < time.time() - 7 * 86400:
                del inv[code]
                changed = True
            elif v["probe"] == pid and not v.get("used"):
                v["used"] = int(time.time())
                v["config"] = ""
                changed = True
        if changed:
            save_json(INVITES, inv)


def add_probe(pid, rotate=False):
    if not ID_RE.match(pid):
        sys.exit("id пробы: латиница/цифры/-/_, до 40 символов")
    p = probes()
    if pid in p and not rotate:
        sys.exit(f"проба {pid} уже есть. Новый токен (старый перестанет работать): add-probe {pid} --rotate")
    tok = secrets.token_urlsafe(24)
    p[pid] = h(tok)
    save_json(PROBES, p)
    return tok


def invite(pid, config):
    if pid not in probes():
        sys.exit(f"нет пробы {pid} — сначала add-probe")
    code = secrets.token_urlsafe(18)
    with LOCK:
        inv = load_json(INVITES)
        inv[code] = {"probe": pid, "config": config, "exp": int(time.time()) + INVITE_TTL}
        save_json(INVITES, inv)
    return code


def ago(t):
    d = int(time.time()) - int(t or 0)
    return f"{d // 60} мин" if d < 7200 else f"{d // 3600} ч"


def status():
    c = db()
    now = int(time.time())
    known = probes()
    rows = {r[0]: r for r in c.execute(
        "SELECT probe, MAX(recv), ip, version, platform, sub_ok, manifest_seq FROM reports GROUP BY probe")}
    print("== пробы")
    for pid in sorted(set(known) | set(rows)):
        r = rows.get(pid)
        if not r:
            print(f"  {pid:18} НИ РАЗУ НЕ ОТЧИТЫВАЛАСЬ")
            continue
        flag = "МОЛЧИТ" if now - r[1] > SILENT_AFTER else "жива"
        print(f"  {pid:18} {flag:7} {ago(r[1]):>7} назад  ip={r[2]}  v{r[3]} {r[4]}  подписка={'ok' if r[5] else 'НЕТ'}  манифест={r[6]}")
    print("\n== последние исходы (по каждой пробе — свежий отчёт)")
    for pid in sorted(rows):
        rid, body = c.execute("SELECT id, body FROM reports WHERE probe=? ORDER BY id DESC LIMIT 1", (pid,)).fetchone()
        g = (json.loads(body).get("guard") or {}) if body else {}
        extra = f"  bad={list(g.get('bad_until', {}))}" if g.get("bad_until") else ""
        print(f"  [{pid}] сторож: текущая={g.get('current')} ждёт={g.get('pending_ver')}{extra}")
        for name, outcome, kbps, so, sn, err in c.execute(
                "SELECT name,outcome,kbps,series_ok,series_n,err FROM results WHERE report=? ORDER BY name", (rid,)):
            mark = "✅" if outcome == "ok" else ("⚠️" if outcome in ("flaky", "throttled", "site_error") else "❌")
            print(f"    {mark} {(name or '')[:40]:40} {outcome:11} {kbps or 0:>6} КБ/с  серия {so}/{sn}  {(err or '')[:60]}")


def history(pid, hours=24):
    c = db()
    since = int(time.time()) - int(hours) * 3600
    for recv, name, outcome, kbps in c.execute(
            "SELECT p.recv, r.name, r.outcome, r.kbps FROM results r JOIN reports p ON r.report = p.id "
            "WHERE r.probe=? AND p.recv>=? ORDER BY p.recv, r.name", (pid, since)):
        print(time.strftime("%d.%m %H:%M", time.localtime(recv)), f"{(name or '')[:40]:40} {outcome:11} {kbps}")


def main(a):
    os.makedirs(os.path.join(STATIC, "dl"), exist_ok=True)
    if a[:1] == ["serve"]:
        host, port = os.environ.get("GEZPROBE_HUB_LISTEN", "127.0.0.1:8471").rsplit(":", 1)
        db().close()
        ThreadingHTTPServer((host, int(port)), H).serve_forever()
    elif a[:1] == ["add-probe"] and len(a) in (2, 3):
        print(add_probe(a[1], rotate="--rotate" in a))
    elif a[:1] == ["invite"] and len(a) == 2:
        print(invite(a[1], sys.stdin.read()))
    elif a[:1] == ["status"]:
        status()
    elif a[:1] == ["panel-invite"]:
        p, store = panel()
        print(f"{PUBLIC}/panel#setup={store.new_setup()}\nСсылка действует 15 минут, одна привязка.")
    elif a[:1] == ["panel-keys"]:
        p, store = panel()
        keys = store.keys()
        if a[1:2] == ["rm"] and len(a) == 3:
            if keys.pop(a[2], None) is None:
                sys.exit("нет такого ключа")
            store.save_keys(keys)
            store.drop_all_sessions()
            print("ключ отвязан, все сессии панели закрыты")
        else:
            for kid, k in keys.items():
                used = time.strftime("%d.%m %H:%M", time.localtime(k["used"])) if k.get("used") else "не входил"
                print(f"{kid}  {k['name']}  добавлен {time.strftime('%d.%m.%Y', time.localtime(k['added']))}  вход: {used}")
            if not keys:
                print("ключей нет — привязать: panel-invite")
    elif a[:1] == ["probe-abroad"] and len(a) in (2, 3):
        m = probe_meta()
        m.setdefault(a[1], {})["abroad"] = a[2:3] != ["off"]
        with open(META_FILE + ".tmp", "w") as f:
            json.dump(m, f, ensure_ascii=False, indent=1)
        os.replace(META_FILE + ".tmp", META_FILE)
        print(f"{a[1]}: {'вне РФ — в общий вердикт не входит' if m[a[1]]['abroad'] else 'в РФ — учитывается'}")
    elif a[:1] == ["history"] and len(a) >= 2:
        history(a[1], a[2] if len(a) > 2 else 24)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
