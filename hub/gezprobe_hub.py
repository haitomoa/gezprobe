#!/usr/bin/env python3
"""gezprobe hub — приёмник отчётов проб (stdlib + SQLite). Стоит за nginx/Cloudflare.

    gezprobe_hub.py serve                          HTTP на 127.0.0.1:8471 (GEZPROBE_HUB_LISTEN)
    gezprobe_hub.py add-probe <id> [--rotate]      выдать токен новой пробе (печатается один раз)
    gezprobe_hub.py invite <id> < config.toml      приглашение на установку одной командой (48 ч, печатает код)
    gezprobe_hub.py status                         кто жив, кто молчит, последние исходы по хостам
    gezprobe_hub.py history <probe> [часы]         исходы по времени (по часам приёмника)

Установка одной командой (код из `invite`):
    Windows:  irm https://probe.gezzolith.com/i/<код> | iex
    Linux:    curl -fsSL https://probe.gezzolith.com/i/<код>.sh | sudo sh
Удаление:   irm https://probe.gezzolith.com/u | iex      /  curl -fsSL https://probe.gezzolith.com/u.sh | sudo sh

Данные: GEZPROBE_HUB_DIR (по умолчанию ~/gezprobe-hub): hub.db, probes.json (sha256 токенов), invites.json,
static/ (manifest.json → /m/manifest.json, файлы релиза → /dl/<имя>). Шаблоны установщиков — рядом с этим файлом.
"""
import base64, hashlib, json, os, re, secrets, sqlite3, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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

    def reply(self, code, body=b"", ctype="text/plain; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # пробы отличают ответ приёмника от ошибок Cloudflare/сети: виновата версия только при 4xx ОТСЮДА
        self.send_header("X-Gezprobe-Hub", "1")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/health":
            return self.reply(200, "ok")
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
        c = db()
        with c:
            cur = c.execute(
                "INSERT INTO reports(recv,ts,probe,ip,version,platform,manifest_seq,sub_ok,sub_err,body) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (now, rep.get("ts"), pid, self.client_ip(), rep.get("version"), rep.get("platform"),
                 rep.get("manifest_seq"), int(bool(sub.get("ok"))), sub.get("err"), raw.decode("utf-8", "replace")))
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
    elif a[:1] == ["history"] and len(a) >= 2:
        history(a[1], a[2] if len(a) > 2 else 24)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
