#!/usr/bin/env python3
"""gezprobe hub — приёмник отчётов проб (stdlib + SQLite). Стоит за nginx/Cloudflare.

    gezprobe_hub.py serve                      HTTP на 127.0.0.1:8471 (GEZPROBE_HUB_LISTEN)
    gezprobe_hub.py add-probe <id>             выдать токен новой пробе (печатается один раз)
    gezprobe_hub.py status                     кто жив, кто молчит, последние исходы по хостам
    gezprobe_hub.py history <probe> [часы]     исходы по времени

Данные: GEZPROBE_HUB_DIR (по умолчанию ~/gezprobe-hub): hub.db, probes.json (sha256 токенов),
static/ (manifest.json → /m/manifest.json, файлы релиза → /dl/<имя>).
"""
import hashlib, json, os, secrets, sqlite3, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIR = os.environ.get("GEZPROBE_HUB_DIR", os.path.expanduser("~/gezprobe-hub"))
DB = os.path.join(DIR, "hub.db")
PROBES = os.path.join(DIR, "probes.json")
STATIC = os.path.join(DIR, "static")
SILENT_AFTER = 3600
MAX_BODY = 512 * 1024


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


def probes():
    try:
        return json.load(open(PROBES))
    except FileNotFoundError:
        return {}


def h(tok):
    return hashlib.sha256(tok.encode()).hexdigest()


class H(BaseHTTPRequestHandler):
    server_version = "gezprobe-hub"

    def log_message(self, fmt, *a):
        sys.stderr.write("%s %s\n" % (self.client_ip(), fmt % a))

    def client_ip(self):
        return self.headers.get("CF-Connecting-IP") or self.headers.get("X-Real-IP") or self.client_address[0]

    def reply(self, code, body=b"", ctype="text/plain; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, b"ok")
        for prefix, sub in (("/m/", ""), ("/dl/", "dl")):
            if self.path.startswith(prefix):
                name = self.path[len(prefix):].split("?")[0]
                if not name or "/" in name or name.startswith("."):
                    return self.reply(404)
                p = os.path.join(STATIC, sub, name)
                if os.path.isfile(p):
                    return self.reply(200, open(p, "rb").read(), "application/octet-stream")
        self.reply(404)

    def do_POST(self):
        if self.path != "/r":
            return self.reply(404)
        auth = self.headers.get("Authorization", "")
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            return self.reply(413)
        raw = self.rfile.read(n)
        try:
            rep = json.loads(raw)
            pid = str(rep["probe_id"])
        except Exception:
            return self.reply(400)
        want = probes().get(pid)
        if not want or not auth.startswith("Bearer ") or not secrets.compare_digest(h(auth[7:]), want):
            return self.reply(403)
        c = db()
        with c:
            cur = c.execute(
                "INSERT INTO reports(recv,ts,probe,ip,version,platform,manifest_seq,sub_ok,sub_err,body) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (int(time.time()), rep.get("ts"), pid, self.client_ip(), rep.get("version"), rep.get("platform"),
                 rep.get("manifest_seq"), int(bool(rep.get("sub", {}).get("ok"))), rep.get("sub", {}).get("err"),
                 raw.decode("utf-8", "replace")))
            for r in rep.get("results", []):
                c.execute("INSERT INTO results VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (cur.lastrowid, rep.get("ts"), pid, r.get("name"), r.get("kind"), r.get("proto"), r.get("entry"),
                           r.get("outcome"), r.get("kbps"), r.get("series_ok"), r.get("series_n"), r.get("tcp_ms"),
                           r.get("ttfb_ms"), r.get("err")))
        c.close()
        self.reply(204)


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
        rid = c.execute("SELECT MAX(id) FROM reports WHERE probe=?", (pid,)).fetchone()[0]
        print(f"  [{pid}]")
        for name, outcome, kbps, so, sn, err in c.execute(
                "SELECT name,outcome,kbps,series_ok,series_n,err FROM results WHERE report=? ORDER BY name", (rid,)):
            mark = "✅" if outcome == "ok" else ("⚠️" if outcome in ("flaky", "throttled") else "❌")
            print(f"    {mark} {name[:40]:40} {outcome:11} {kbps or 0:>6} КБ/с  серия {so}/{sn}  {(err or '')[:60]}")


def history(pid, hours=24):
    c = db()
    since = int(time.time()) - int(hours) * 3600
    for ts, name, outcome, kbps in c.execute(
            "SELECT ts,name,outcome,kbps FROM results WHERE probe=? AND ts>=? ORDER BY ts,name", (pid, since)):
        print(time.strftime("%d.%m %H:%M", time.localtime(ts)), f"{name[:40]:40} {outcome:11} {kbps}")


def main(a):
    os.makedirs(os.path.join(STATIC, "dl"), exist_ok=True)
    if a[:1] == ["serve"]:
        host, port = os.environ.get("GEZPROBE_HUB_LISTEN", "127.0.0.1:8471").rsplit(":", 1)
        db().close()
        ThreadingHTTPServer((host, int(port)), H).serve_forever()
    elif a[:1] == ["add-probe"] and len(a) == 2:
        p = probes()
        tok = secrets.token_urlsafe(24)
        p[a[1]] = h(tok)
        fd = os.open(PROBES + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, json.dumps(p, indent=1).encode())
        os.close(fd)
        os.replace(PROBES + ".tmp", PROBES)
        print(tok)
    elif a[:1] == ["status"]:
        status()
    elif a[:1] == ["history"]:
        history(a[1], a[2] if len(a) > 2 else 24)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
