"""Тесты панели: WebAuthn-регистрация и вход программным аутентификатором (ES256), отказы, доступ к данным."""
import base64, hashlib, json, os, struct, sys, tempfile, threading, unittest, urllib.error, urllib.request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

PUBLIC = "https://probe.test"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def cbor(v):
    def head(major, n):
        if n < 24: return bytes([major << 5 | n])
        if n < 256: return bytes([major << 5 | 24, n])
        if n < 65536: return bytes([major << 5 | 25]) + struct.pack(">H", n)
        return bytes([major << 5 | 26]) + struct.pack(">I", n)
    if isinstance(v, bool): return bytes([0xF5 if v else 0xF4])
    if isinstance(v, int): return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str): b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, dict): return head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())
    raise TypeError(v)


class Authenticator:
    def __init__(self, rp_id="probe.test"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred = os.urandom(16)
        self.rp = hashlib.sha256(rp_id.encode()).digest()
        self.count = 0

    def create(self, challenge, origin=PUBLIC):
        n = self.key.public_key().public_numbers()
        cose = cbor({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        ad = self.rp + bytes([0x45]) + struct.pack(">I", 0) + bytes(16) + struct.pack(">H", 16) + self.cred + cose
        cd = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": origin}).encode()
        return {"clientDataJSON": b64u(cd), "attestationObject": b64u(cbor({"fmt": "none", "attStmt": {}, "authData": ad}))}

    def get(self, challenge, origin=PUBLIC, flags=0x05):
        self.count += 1
        ad = self.rp + bytes([flags]) + struct.pack(">I", self.count)
        cd = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}).encode()
        sig = self.key.sign(ad + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64u(self.cred), "clientDataJSON": b64u(cd), "authenticatorData": b64u(ad), "signature": b64u(sig)}


class PanelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        os.environ["GEZPROBE_HUB_DIR"] = cls.dir
        os.environ["GEZPROBE_HUB_PUBLIC"] = PUBLIC
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import importlib, gezprobe_hub
        cls.hub = importlib.reload(gezprobe_hub)
        cls.srv = cls.hub.ThreadingHTTPServer(("127.0.0.1", 0), cls.hub.H)
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.auth = Authenticator()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def req(self, path, body=None, cookie=None, origin=PUBLIC):
        r = urllib.request.Request(self.url + path, data=None if body is None else json.dumps(body).encode(),
                                   method="GET" if body is None else "POST")
        r.add_header("Origin", origin)
        if cookie:
            r.add_header("Cookie", "gp_s=" + cookie)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, json.loads(resp.read() or b"{}"), resp.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}"), e.headers

    @staticmethod
    def cookie_of(h):
        return h.get("Set-Cookie", "").split(";")[0].split("=", 1)[1]

    def test_1_full_flow(self):
        self.assertEqual(self.req("/panel/api/data")[0], 401)
        self.assertEqual(self.req("/panel/api/register/begin", {"setup": "nope"})[0], 403)
        _, store = self.hub.panel()
        code = store.new_setup()
        st, o, _ = self.req("/panel/api/register/begin", {"setup": code})
        self.assertEqual(st, 200)
        self.assertEqual(o["authenticatorSelection"]["userVerification"], "required")
        st, r, h = self.req("/panel/api/register/finish", {"setup": code, "name": "тест", **self.auth.create(o["challenge"])})
        self.assertEqual(st, 200, r)
        sess = self.cookie_of(h)
        self.assertIn("HttpOnly", h["Set-Cookie"]); self.assertIn("SameSite=Strict", h["Set-Cookie"])
        self.assertEqual(self.req("/panel/api/data", cookie=sess)[0], 200)
        # код привязки одноразовый
        st, o2, _ = self.req("/panel/api/register/begin", {"setup": code})
        self.assertEqual(st, 403)
        # вход
        _, o, _ = self.req("/panel/api/login/begin", {})
        st, r, h = self.req("/panel/api/login/finish", self.auth.get(o["challenge"]))
        self.assertEqual(st, 200, r)
        self.assertEqual(self.req("/panel/api/data", cookie=self.cookie_of(h))[0], 200)
        # выход гасит сессию
        self.req("/panel/api/logout", {}, cookie=sess)
        self.assertEqual(self.req("/panel/api/data", cookie=sess)[0], 401)

    def test_2_rejections(self):
        _, o, _ = self.req("/panel/api/login/begin", {})
        # повтор challenge
        a = self.auth.get(o["challenge"])
        self.assertEqual(self.req("/panel/api/login/finish", a)[0], 200)
        self.assertEqual(self.req("/panel/api/login/finish", a)[0], 400)
        # чужой origin внутри clientData
        _, o, _ = self.req("/panel/api/login/begin", {})
        self.assertEqual(self.req("/panel/api/login/finish", self.auth.get(o["challenge"], origin="https://evil.test"))[0], 400)
        # без проверки пользователя (UV)
        _, o, _ = self.req("/panel/api/login/begin", {})
        self.assertEqual(self.req("/panel/api/login/finish", self.auth.get(o["challenge"], flags=0x01))[0], 400)
        # чужой ключ
        _, o, _ = self.req("/panel/api/login/begin", {})
        other = Authenticator(); other.cred = self.auth.cred
        self.assertEqual(self.req("/panel/api/login/finish", other.get(o["challenge"]))[0], 400)
        # запрос с чужого сайта (CSRF)
        self.assertEqual(self.req("/panel/api/login/begin", {}, origin="https://evil.test")[0], 403)
        # поддельная сессия
        self.assertEqual(self.req("/panel/api/data", cookie="forged")[0], 401)

    def test_3_page_headers(self):
        with urllib.request.urlopen(self.url + "/panel") as r:
            self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
            self.assertIn(b"/panel/app.js", r.read())


if __name__ == "__main__":
    unittest.main()
