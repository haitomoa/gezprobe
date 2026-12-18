"""Панель приёмника: /panel — табло проб, вход только по passkey (WebAuthn).

Первый (и любой следующий) ключ привязывается по одноразовой ссылке:
    gezprobe_hub.py panel-invite            → https://probe.<домен>/panel#setup=<код> (15 минут)
    gezprobe_hub.py panel-keys              список привязанных ключей
    gezprobe_hub.py panel-keys rm <id>      отвязать ключ (и выйти на всех устройствах)

Проверка WebAuthn своя (CBOR + cryptography): attestation "none", обязательны присутствие и проверка пользователя
(UP+UV), сверка origin, rpIdHash, challenge, счётчика подписей. Сессия — cookie HttpOnly/Secure/SameSite=Strict, 30 дней.
"""
import base64, hashlib, json, os, secrets, struct, threading, time
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

SESSION_TTL = 30 * 86400
SETUP_TTL = 15 * 60
CHALLENGE_TTL = 300
COOKIE = "gp_s"

_lock = threading.Lock()
_challenges = {}  # challenge(b64url) -> (kind, expires)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------------------------------------------------------------- CBOR (ровно столько, сколько нужно WebAuthn)

def cbor_decode(data, i=0):
    """Возвращает (значение, следующая позиция)."""
    ib = data[i]
    major, info = ib >> 5, ib & 31
    i += 1
    if info < 24:
        val = info
    elif info == 24:
        val = data[i]; i += 1
    elif info == 25:
        val = struct.unpack(">H", data[i:i + 2])[0]; i += 2
    elif info == 26:
        val = struct.unpack(">I", data[i:i + 4])[0]; i += 4
    elif info == 27:
        val = struct.unpack(">Q", data[i:i + 8])[0]; i += 8
    else:
        raise ValueError("CBOR: неопределённая длина не поддерживается")
    if major == 0:
        return val, i
    if major == 1:
        return -1 - val, i
    if major == 2:
        return bytes(data[i:i + val]), i + val
    if major == 3:
        return data[i:i + val].decode(), i + val
    if major == 4:
        out = []
        for _ in range(val):
            v, i = cbor_decode(data, i)
            out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(val):
            k, i = cbor_decode(data, i)
            v, i = cbor_decode(data, i)
            out[k] = v
        return out, i
    if major == 7:
        return {20: False, 21: True, 22: None}.get(info), i
    raise ValueError("CBOR: тип %d" % major)


# ---------------------------------------------------------------- ключи COSE

def cose_to_pem(cose):
    """COSE_Key → (PEM SubjectPublicKeyInfo, alg)."""
    kty, alg = cose.get(1), cose.get(3)
    if kty == 2 and alg == -7 and cose.get(-1) == 1:  # EC2 P-256, ES256
        x, y = cose[-2], cose[-3]
        key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    elif kty == 1 and alg == -8 and cose.get(-1) == 6:  # OKP Ed25519
        key = ed25519.Ed25519PublicKey.from_public_bytes(cose[-2])
    elif kty == 3 and alg == -257:  # RSA, RS256
        key = rsa.RSAPublicNumbers(int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-1], "big")).public_key()
    else:
        raise ValueError("неподдерживаемый тип ключа")
    pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return pem, alg


def verify_sig(pem, alg, sig, data):
    key = serialization.load_pem_public_key(pem.encode())
    try:
        if alg == -7:
            key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        elif alg == -8:
            key.verify(sig, data)
        elif alg == -257:
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            return False
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------- состояние

class Store:
    def __init__(self, dir_, public):
        self.dir = dir_
        self.public = public.rstrip("/")
        self.rp_id = urlparse(self.public).hostname
        self.keys_path = os.path.join(dir_, "panel-keys.json")
        self.sess_path = os.path.join(dir_, "panel-sessions.json")
        self.setup_path = os.path.join(dir_, "panel-setup.json")

    def _load(self, p):
        try:
            return json.load(open(p))
        except (FileNotFoundError, ValueError):
            return {}

    def _save(self, p, obj):
        tmp = p + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)

    # --- одноразовые коды привязки
    def new_setup(self):
        code = secrets.token_urlsafe(24)
        with _lock:
            s = {k: v for k, v in self._load(self.setup_path).items() if v > time.time()}
            s[hashlib.sha256(code.encode()).hexdigest()] = int(time.time()) + SETUP_TTL
            self._save(self.setup_path, s)
        return code

    def setup_valid(self, code, consume=False):
        h = hashlib.sha256((code or "").encode()).hexdigest()
        with _lock:
            s = self._load(self.setup_path)
            ok = s.get(h, 0) > time.time()
            if ok and consume:
                del s[h]
                self._save(self.setup_path, s)
        return ok

    # --- сессии
    def new_session(self):
        tok = secrets.token_urlsafe(32)
        with _lock:
            s = {k: v for k, v in self._load(self.sess_path).items() if v > time.time()}
            s[hashlib.sha256(tok.encode()).hexdigest()] = int(time.time()) + SESSION_TTL
            self._save(self.sess_path, s)
        return tok

    def session_ok(self, tok):
        if not tok:
            return False
        return self._load(self.sess_path).get(hashlib.sha256(tok.encode()).hexdigest(), 0) > time.time()

    def drop_session(self, tok):
        with _lock:
            s = self._load(self.sess_path)
            s.pop(hashlib.sha256((tok or "").encode()).hexdigest(), None)
            self._save(self.sess_path, s)

    def drop_all_sessions(self):
        with _lock:
            self._save(self.sess_path, {})

    # --- ключи
    def keys(self):
        return self._load(self.keys_path)

    def save_keys(self, k):
        with _lock:
            self._save(self.keys_path, k)


def new_challenge(kind):
    ch = b64u(secrets.token_bytes(32))
    now = time.time()
    with _lock:
        for k in [k for k, (_, exp) in _challenges.items() if exp < now]:
            del _challenges[k]
        _challenges[ch] = (kind, now + CHALLENGE_TTL)
    return ch


def take_challenge(ch, kind):
    with _lock:
        v = _challenges.pop(ch, None)
    return bool(v) and v[0] == kind and v[1] > time.time()


def check_client_data(store, cdj_raw, kind):
    cd = json.loads(cdj_raw)
    if cd.get("type") != kind:
        raise ValueError("тип clientData")
    if cd.get("origin") != store.public:
        raise ValueError("чужой origin")
    want = "registration" if kind == "webauthn.create" else "login"
    if not take_challenge(cd.get("challenge", ""), want):
        raise ValueError("challenge устарел или чужой")


def parse_auth_data(store, ad):
    if ad[:32] != hashlib.sha256(store.rp_id.encode()).digest():
        raise ValueError("rpIdHash")
    flags = ad[32]
    if not flags & 0x01 or not flags & 0x04:
        raise ValueError("нужны присутствие и проверка пользователя")
    count = struct.unpack(">I", ad[33:37])[0]
    return flags, count


def register_begin(store):
    return {
        "challenge": new_challenge("registration"),
        "rp": {"id": store.rp_id, "name": "gezprobe"},
        "user": {"id": b64u(b"owner"), "name": "owner", "displayName": "Владелец"},
        "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in (-7, -8, -257)],
        "excludeCredentials": [{"type": "public-key", "id": k} for k in store.keys()],
        "authenticatorSelection": {"residentKey": "required", "userVerification": "required"},
        "attestation": "none",
        "timeout": 120000,
    }


def register_finish(store, body):
    cdj = unb64u(body["clientDataJSON"])
    check_client_data(store, cdj, "webauthn.create")
    att, _ = cbor_decode(unb64u(body["attestationObject"]))
    ad = att["authData"]
    flags, count = parse_auth_data(store, ad)
    if not flags & 0x40:
        raise ValueError("нет данных ключа")
    cred_len = struct.unpack(">H", ad[53:55])[0]
    cred_id = ad[55:55 + cred_len]
    cose, _ = cbor_decode(ad, 55 + cred_len)
    pem, alg = cose_to_pem(cose)
    keys = store.keys()
    name = (body.get("name") or "ключ").strip()[:40] or "ключ"
    keys[b64u(cred_id)] = {"pem": pem, "alg": alg, "count": count, "name": name, "added": int(time.time()), "used": 0}
    store.save_keys(keys)
    return name


def login_begin(store):
    return {
        "challenge": new_challenge("login"),
        "rpId": store.rp_id,
        "allowCredentials": [],  # ключи резидентные — браузер сам предложит
        "userVerification": "required",
        "timeout": 120000,
    }


def login_finish(store, body):
    keys = store.keys()
    k = keys.get(body.get("id", ""))
    if not k:
        raise ValueError("ключ не привязан")
    cdj = unb64u(body["clientDataJSON"])
    check_client_data(store, cdj, "webauthn.get")
    ad = unb64u(body["authenticatorData"])
    _, count = parse_auth_data(store, ad)
    if not verify_sig(k["pem"], k["alg"], unb64u(body["signature"]), ad + hashlib.sha256(cdj).digest()):
        raise ValueError("подпись неверна")
    if count and k["count"] and count <= k["count"]:
        raise ValueError("счётчик ключа откатился — возможна копия ключа")
    k["count"], k["used"] = count, int(time.time())
    store.save_keys(keys)


# ---------------------------------------------------------------- данные табло

FAIL = ("no_tcp", "tunnel_fail", "error")


def dashboard_data(conn, known_probes, hours, meta=None):
    meta = meta or {}
    now = int(time.time())
    since = now - hours * 3600
    probes = []
    for pid, recv, ip, ver, plat, sub_ok, body, vpn in conn.execute(
            "SELECT probe, recv, ip, version, platform, sub_ok, body, vpn FROM reports WHERE id IN "
            "(SELECT MAX(id) FROM reports GROUP BY probe)"):
        try:
            b = json.loads(body)
        except ValueError:
            b = {}
        g = b.get("guard") or {}
        net = b.get("net") if isinstance(b.get("net"), dict) else {}
        probes.append({"id": pid, "last": recv, "ip": ip, "version": ver, "platform": plat, "sub_ok": bool(sub_ok),
                       "vpn": vpn or 0, "vpn_iface": " ".join(x for x in (net.get("iface"), net.get("desc")) if x),
                       "guard": {"current": g.get("current"), "pending": g.get("pending_ver"),
                                 "bad": list((g.get("bad_until") or {}).keys())}})
    seen = {p["id"] for p in probes}
    probes += [{"id": p, "last": None} for p in sorted(known_probes) if p not in seen]
    for p in probes:  # проба вне РФ — контроль доступности сервера, не показатель блокировок
        p["abroad"] = bool((meta.get(p["id"]) or {}).get("abroad"))
    series = {}
    vpn_marks = {}
    for pid, recv, vpn in conn.execute("SELECT probe, recv, vpn FROM reports WHERE recv >= ? AND vpn = 1 ORDER BY recv", (since,)):
        vpn_marks.setdefault(pid, []).append([recv, vpn])
    for pid, recv, name, kind, entry, outcome, kbps, so, sn, err, vpn in conn.execute(
            "SELECT r.probe, p.recv, r.name, r.kind, r.entry, r.outcome, r.kbps, r.series_ok, r.series_n, r.err, p.vpn "
            "FROM results r JOIN reports p ON r.report = p.id WHERE p.recv >= ? ORDER BY p.recv", (since,)):
        t = series.setdefault(pid, {}).setdefault(name or "?", {"kind": kind, "entry": entry, "points": []})
        t["entry"] = entry
        if vpn:  # проба шла через наш VPN — её «работает» ничего не говорит об этой сети
            outcome, kbps, err = "via_us", 0, ""
        t["points"].append([recv, outcome, kbps or 0, so or 0, sn or 0, (err or "")[:160]])
    # отчёт «через VPN»: во всех лентах этой пробы — точка vpn (проверки не показательны)
    for pid, marks in vpn_marks.items():
        for t in series.get(pid, {}).values():
            for recv, vpn in marks:
                t["points"].append([recv, "vpn", 0, 0, 0, ""])
            t["points"].sort(key=lambda x: x[0])
    return {"now": now, "hours": hours, "probes": probes, "series": series}
