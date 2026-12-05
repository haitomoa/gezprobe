"""Тесты приёмника: авторизация, заголовок приёмника, приглашения, add-probe. python3 -m unittest -v"""
import base64, importlib, json, os, sys, tempfile, threading, unittest, urllib.error, urllib.request


class HubTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        os.environ["GEZPROBE_HUB_DIR"] = cls.dir
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import gezprobe_hub
        cls.hub = importlib.reload(gezprobe_hub)
        os.makedirs(os.path.join(cls.dir, "static", "dl"))
        rel = {"version": "0.1.1", "guard": {"x86_64-linux": {"sha256": "ab" * 32}, "x86_64-windows": {"sha256": "cd" * 32}}}
        json.dump({"payload": base64.b64encode(json.dumps(rel).encode()).decode(), "sig": ""},
                  open(os.path.join(cls.dir, "static", "dl", "release.json"), "w"))
        cls.tok = cls.hub.add_probe("p1")
        cls.srv = cls.hub.ThreadingHTTPServer(("127.0.0.1", 0), cls.hub.H)
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def req(self, path, body=None, tok=None):
        r = urllib.request.Request(self.url + path, data=body, method="POST" if body is not None else "GET")
        if tok:
            r.add_header("Authorization", "Bearer " + tok)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read().decode(), resp.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), e.headers

    def report(self, pid="p1"):
        return json.dumps({"probe_id": pid, "ts": 1, "sub": {"ok": True}, "results": [{"name": "h", "outcome": "ok"}]}).encode()

    def test_report_auth(self):
        self.assertEqual(self.req("/r", self.report(), self.tok)[0], 204)
        code, _, hdr = self.req("/r", self.report(), "wrong")
        self.assertEqual(code, 403)
        self.assertEqual(hdr.get("X-Gezprobe-Hub"), "1")  # проба отличает отказ приёмника от ошибки CF
        self.assertEqual(self.req("/r", self.report("nobody"), self.tok)[0], 403)

    def test_bad_bodies_do_not_crash(self):
        self.assertEqual(self.req("/r", b"not json", self.tok)[0], 400)
        weird = json.dumps({"probe_id": "p1", "sub": "строка", "results": [1, None, {"name": "x"}]}).encode()
        self.assertEqual(self.req("/r", weird, self.tok)[0], 204)

    def test_add_probe_refuses_existing(self):
        with self.assertRaises(SystemExit):
            self.hub.add_probe("p1")
        with self.assertRaises(SystemExit):
            self.hub.add_probe("../evil")

    def test_invite_lifecycle(self):
        tok = self.hub.add_probe("p2")
        code = self.hub.invite("p2", 'probe_id = "p2"\ntoken = "%s"\n' % tok)
        st, ps1, _ = self.req(f"/i/{code}")
        self.assertEqual(st, 200)
        self.assertIn("cd" * 32, ps1)
        self.assertIn(base64.b64encode(('probe_id = "p2"\ntoken = "%s"\n' % tok).encode()).decode(), ps1)
        st, sh, _ = self.req(f"/i/{code}.sh")
        self.assertEqual(st, 200)
        self.assertIn("ab" * 32, sh)
        self.assertNotIn("@@", sh + ps1)
        self.assertEqual(self.req(f"/s/{code}")[1], "wait")
        self.assertEqual(self.req("/r", self.report("p2"), tok)[0], 204)  # первый отчёт гасит приглашение
        self.assertEqual(self.req(f"/s/{code}")[1], "ok")
        self.assertEqual(self.req(f"/i/{code}")[0], 410)
        self.assertEqual(json.load(open(os.path.join(self.dir, "invites.json")))[code]["config"], "")

    def test_vpn_flagging(self):
        import sqlite3
        tok = self.hub.add_probe("pv")
        body = json.dumps({"probe_id": "pv", "net": {"vpn": True, "iface": "Happ"}, "results": []}).encode()
        self.assertEqual(self.req("/r", body, tok)[0], 204)
        open(os.path.join(self.dir, "our-nets.txt"), "w").write("127.0.0.0/8\n")  # тестовый «наш сервер»
        self.assertEqual(self.req("/r", self.report("pv"), tok)[0], 204)
        os.remove(os.path.join(self.dir, "our-nets.txt"))
        self.assertEqual(self.req("/r", self.report("pv"), tok)[0], 204)
        c = sqlite3.connect(os.path.join(self.dir, "hub.db"))
        self.assertEqual([r[0] for r in c.execute("SELECT vpn FROM reports WHERE probe='pv' ORDER BY id")], [1, 2, 0])
        import panel
        d = panel.dashboard_data(c, ["pv"], 24)
        outs = [p[1] for p in d["series"]["pv"]["h"]["points"]]
        self.assertEqual(sorted(outs), ["ok", "via_us", "vpn"])  # в тесте все три отчёта в одну секунду

    def test_unknown_invite_and_uninstall(self):
        self.assertEqual(self.req("/i/AAAAAAAAAAAAAAAAAAAA")[0], 410)
        self.assertEqual(self.req("/i/short")[0], 404)
        self.assertEqual(self.req("/u")[0], 200)
        self.assertEqual(self.req("/u.sh")[0], 200)


if __name__ == "__main__":
    unittest.main()
