import http.client
import importlib.util
import socket
import sqlite3
import threading
import time
import unittest
from unittest import mock

import _load

dashboard = _load.load("ctf_dashboard", "dashboard.py")
recon = _load.load("ctf_recon", "recon/service.py")
fileshare = _load.load("ctf_corp_fileshare", "corp/fileshare/service.py")
lan_ratelimit = _load.load("ctf_lan_ratelimit", "ctfd-plugins/lan_ratelimit/__init__.py")
HAS_FLASK = importlib.util.find_spec("flask") is not None


class DashboardHardeningTests(unittest.TestCase):
    def setUp(self):
        self.srv = dashboard.make_server("127.0.0.1", 0)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_rejects_dns_rebinding_host_header(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.putrequest("GET", "/", skip_host=True)
        conn.putheader("Host", f"evil.example:{self.port}")
        conn.endheaders()
        resp = conn.getresponse()
        self.assertEqual(resp.status, 403)
        conn.close()

    def test_accepts_localhost_and_blocks_cross_origin_post(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{self.port}"})
        self.assertEqual(conn.getresponse().status, 200)

        conn.request(
            "POST",
            "/api/selftest",
            body=b"{}",
            headers={
                "Host": f"127.0.0.1:{self.port}",
                "Origin": "http://evil.example",
                "X-CSRF-Token": dashboard.CSRF_TOKEN,
            },
        )
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()


class ReconHardeningTests(unittest.TestCase):
    def test_split_ip_limits_preserve_nat_headroom(self):
        self.assertGreaterEqual(recon.MAX_ACTIVE_PER_NAT_IP, 45)
        self.assertEqual(recon._ip_limit("10.10.10.130"), recon.MAX_ACTIVE_PER_STUDENT_IP)
        self.assertEqual(recon._ip_limit("::ffff:10.10.10.130"), recon.MAX_ACTIVE_PER_STUDENT_IP)
        self.assertEqual(recon._ip_limit("127.0.0.1"), recon.MAX_ACTIVE_PER_NAT_IP)
        self.assertEqual(recon._ip_limit("192.168.1.50"), recon.MAX_ACTIVE_PER_NAT_IP)

    def test_per_ip_connection_cap_and_cleanup(self):
        srv = recon.ThreadingTCPServer(("127.0.0.1", 0), recon.SecretCommandHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        conns = []
        try:
            with mock.patch.object(recon, "MAX_ACTIVE_PER_NAT_IP", 6):
                for _ in range(6):
                    s = socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=2)
                    s.recv(64)
                    conns.append(s)

                extra = socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=2)
                extra.settimeout(2)
                self.assertEqual(extra.recv(64), b"")
                extra.close()
        finally:
            for s in conns:
                s.close()
            srv.shutdown()
            srv.server_close()

    def test_ftp_command_cap_closes_session(self):
        srv = recon.ThreadingTCPServer(("127.0.0.1", 0), recon.AnonFTPHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            s = socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=2)
            s.settimeout(2)
            s.recv(1024)  # banner
            for _ in range(recon.MAX_FTP_COMMANDS):
                s.sendall(b"NOOP\r\n")
                s.recv(1024)
            s.sendall(b"NOOP\r\n")
            self.assertEqual(s.recv(1024), b"")
            s.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_slow_drip_partial_line_hits_session_deadline(self):
        with mock.patch.object(recon, "MAX_SESSION_SEC", 0.25):
            srv = recon.ThreadingTCPServer(("127.0.0.1", 0), recon.SecretCommandHandler)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                t0 = time.monotonic()
                s = socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=2)
                s.settimeout(1.0)
                s.recv(64)  # prompt
                closed = False
                for _ in range(15):
                    try:
                        s.sendall(b"a")
                    except OSError:
                        closed = True
                        break
                    time.sleep(0.05)
                if not closed:
                    closed = s.recv(64) == b""
                elapsed = time.monotonic() - t0
                s.close()
                self.assertTrue(closed)
                self.assertLess(elapsed, 1.0)
            finally:
                srv.shutdown()
                srv.server_close()


class SQLiteBudgetTests(unittest.TestCase):
    def test_sqlite_length_limit_blocks_giant_zeroblob(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE users (username TEXT, password TEXT)")
        conn.execute("INSERT INTO users VALUES ('admin', 'secret')")
        conn.execute("PRAGMA query_only = ON")
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4096)
        with self.assertRaises(sqlite3.Error):
            conn.execute("SELECT zeroblob(1000000)").fetchone()
        row = conn.execute("SELECT username FROM users WHERE username='' OR '1'='1' -- ' AND password='x'").fetchone()
        self.assertEqual(row[0], "admin")
        conn.close()


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class WebappHardeningTests(unittest.TestCase):
    def test_webapp_challenges_and_sqli_guards_intact(self):
        webapp = _load.load("ctf_webapp", "webapp/app.py")
        client = webapp.app.test_client()

        ok_sqli = client.post("/login", data={"username": "admin' OR '1'='1' -- ", "password": "x"})
        self.assertEqual(ok_sqli.status_code, 200)
        self.assertIn(webapp.FLAGS["ch8"].encode(), ok_sqli.data)
        self.assertEqual(ok_sqli.headers.get("Cache-Control"), "no-store, no-transform")

        blob_sqli = client.post("/login", data={"username": "' OR length(zeroblob(1000000))>0 -- ", "password": "x"})
        self.assertEqual(blob_sqli.status_code, 200)
        self.assertIn(b"Database error:", blob_sqli.data)

        stacked_sqli = client.post("/login", data={"username": "'; SELECT 1; -- ", "password": "x"})
        self.assertEqual(stacked_sqli.status_code, 200)
        self.assertIn(b"Database error:", stacked_sqli.data)

        xss = client.get("/ch9/search?q=<b>hi</b>")
        self.assertIn(b"<b>hi</b>", xss.data)
        self.assertIn(webapp.FLAGS["ch9"], xss.headers.get("Set-Cookie", ""))
        self.assertNotIn("HttpOnly", xss.headers.get("Set-Cookie", ""))

        traversal = client.get("/ch10/download?file=../private/admin_notes.txt")
        self.assertIn(webapp.FLAGS["ch10"].encode(), traversal.data)
        for name in ("../../../../app/app.py", "/proc/self/environ", "../../../../etc/shadow"):
            self.assertEqual(client.get("/ch10/download", query_string={"file": name}).status_code, 404)
        escaped = client.get("/ch10/download?file=<script>x</script>")
        self.assertNotIn(b"<script>x</script>", escaped.data)

        badge = client.get("/ch11")
        token = badge.headers["Set-Cookie"].split("badge=")[1].split(";")[0]
        self.assertNotIn("HttpOnly", badge.headers["Set-Cookie"])
        self.assertEqual(webapp.read_badge(token), (webapp.VISITOR_CLAIMS, None))
        header, payload, sig = token.split(".")
        edited = webapp._b64url_encode(b'{"role":"admin"}')
        self.assertIsNone(webapp.read_badge(f"{header}.{edited}.{sig}")[0])
        none_header = webapp._b64url_encode(b'{"alg":"none"}')
        self.assertIsNone(webapp.read_badge(f"{none_header}.{edited}.")[0])
        self.assertIsNone(webapp.read_badge("x" * 5000)[0])
        self.assertIsNone(webapp.read_badge("a.b.c")[0])

        intranet = _load.load("ctf_corp_intranet", "corp/intranet/app.py")
        portal = _load.load("ctf_corp_portal", "corp/portal/app.py")
        self.assertEqual(intranet.app.config["SESSION_COOKIE_NAME"], "intranet_session")
        self.assertEqual(portal.app.config["SESSION_COOKIE_NAME"], "portal_session")


class HardChallengeTests(unittest.TestCase):
    def test_door_controller_protocol(self):
        srv = recon.ThreadingTCPServer(("127.0.0.1", 0), recon.DoorControlHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        def read(sock):
            data = b""
            while len(data) < 6 or len(data) < 7 + data[5]:
                chunk = sock.recv(512)
                if not chunk:
                    break
                data += chunk
            return data

        with socket.create_connection(srv.server_address, timeout=5) as s:
            s.sendall(recon.door_packet(1, 1, b"test"))
            hello = read(s)
            self.assertEqual(hello[3], 0x81)
            token = hello[6:-1]
            s.sendall(recon.door_packet(3, 9, token + b"server-room"))
            self.assertIn(b"bad sequence", read(s))
            s.sendall(recon.door_packet(3, 2, token + b"server-room"))
            self.assertIn(recon.FLAG_DOOR.encode(), read(s))
        with socket.create_connection(srv.server_address, timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\n")
            self.assertIn(b"bad magic", read(s))
            self.assertEqual(s.recv(10), b"")

    def test_ecb_cut_and_paste_and_double_spend(self):
        import tempfile
        import os

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"CH13_DB": os.path.join(tmp, "w.db")}):
                webapp = _load.load("ctf_webapp_hard", "webapp/app.py")
            client = webapp.app.test_client()

            def register(name):
                r = client.post("/ch12/register", data={"name": name})
                return bytes.fromhex(r.headers["Set-Cookie"].split("profile=")[1].split(";")[0])

            guest = register("A" * 12)
            admin_block = register("B" * 11 + "admin" + "\x0b" * 11)[16:32]
            self.assertEqual(webapp.read_profile(guest.hex())["role"], "guest")
            self.assertEqual(webapp.read_profile((guest[:32] + admin_block).hex())["role"], "admin")
            self.assertEqual(webapp.read_profile(webapp.profile_for("a&role=admin"))["role"], "guest")
            for bad in ("", "zz", "00" * 16, "00" * 300):
                self.assertIsNone(webapp.read_profile(bad))

            with mock.patch.object(webapp, "GATEWAY_DELAY_SEC", 0.2):
                client.get("/ch13")
                wallet = client.get_cookie("wallet").value
                client.post("/ch13/redeem", data={"code": "WELCOME500"})
                self.assertIn(b"already used", client.post("/ch13/redeem", data={"code": "WELCOME500"}).data)
                self.assertNotIn(webapp.FLAGS["ch13"].encode(), client.post("/ch13/buy").data)

                client.post("/ch13/reset")
                wallet = client.get_cookie("wallet").value

                def redeem():
                    c = webapp.app.test_client()
                    c.set_cookie("wallet", wallet)
                    c.post("/ch13/redeem", data={"code": "WELCOME500"})

                racers = [threading.Thread(target=redeem) for _ in range(3)]
                for t in racers:
                    t.start()
                for t in racers:
                    t.join()
                self.assertIn(webapp.FLAGS["ch13"].encode(), client.post("/ch13/buy").data)


class CorpFileshareHardeningTests(unittest.TestCase):
    def test_fileshare_split_ip_limits_and_slow_drip_deadline(self):
        self.assertGreaterEqual(fileshare.MAX_ACTIVE_PER_NAT_IP, 45)
        self.assertEqual(fileshare._ip_limit("10.10.10.130"), fileshare.MAX_ACTIVE_PER_STUDENT_IP)
        self.assertEqual(fileshare._ip_limit("127.0.0.1"), fileshare.MAX_ACTIVE_PER_NAT_IP)

        with mock.patch.object(fileshare, "MAX_SESSION_SEC", 0.25):
            srv = fileshare.ThreadingTCPServer(("127.0.0.1", 0), fileshare.FileShareHandler)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                t0 = time.monotonic()
                s = socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=2)
                s.settimeout(1.0)
                s.recv(512)
                closed = False
                for _ in range(15):
                    try:
                        s.sendall(b"a")
                    except OSError:
                        closed = True
                        break
                    time.sleep(0.05)
                if not closed:
                    closed = s.recv(64) == b""
                elapsed = time.monotonic() - t0
                s.close()
                self.assertTrue(closed)
                self.assertLess(elapsed, 1.0)
            finally:
                srv.shutdown()
                srv.server_close()


class CTFdProxyHeaderFilterTests(unittest.TestCase):
    def _run_filter(self, remote, headers, resolver):
        captured = {}

        def app(environ, start_response):
            captured.update(environ)
            start_response("200 OK", [])
            return [b"ok"]

        now = [0.0]
        mw = lan_ratelimit.TrustedProxyHeaderFilter(
            app, ["proxy"], ttl=30.0, empty_ttl=2.0, clock=lambda: now[0], resolver=resolver
        )
        env = {"REMOTE_ADDR": remote}
        env.update(headers)
        mw(env, lambda _s, _h: None)
        return captured, now, mw

    def test_untrusted_peer_strips_forwarded_headers(self):
        env, _, _ = self._run_filter(
            "192.168.1.50",
            {
                "HTTP_X_FORWARDED_FOR": "6.6.6.6",
                "HTTP_CF_CONNECTING_IP": "7.7.7.7",
                "HTTP_X_FORWARDED_PROTO": "https",
                "HTTP_X_FORWARDED_HOST": "evil.com",
            },
            lambda _h: {"172.18.0.5"},
        )
        for key in lan_ratelimit._STRIPPED_PROXY_HEADERS:
            self.assertNotIn(key, env)

    def test_trusted_proxy_sanitizes_xff_and_proto(self):
        env, _, _ = self._run_filter(
            "172.18.0.5",
            {
                "HTTP_X_FORWARDED_FOR": "6.6.6.6, 203.0.113.9, 172.18.0.5",
                "HTTP_X_FORWARDED_PROTO": "http, https",
            },
            lambda _h: {"172.18.0.5"},
        )
        self.assertEqual(env["HTTP_X_FORWARDED_FOR"], "203.0.113.9")
        self.assertEqual(env["HTTP_X_FORWARDED_PROTO"], "https")

        env_cf, _, _ = self._run_filter(
            "172.18.0.5",
            {"HTTP_CF_CONNECTING_IP": "198.51.100.4", "HTTP_X_FORWARDED_FOR": "6.6.6.6"},
            lambda _h: {"172.18.0.5"},
        )
        self.assertEqual(env_cf["HTTP_X_FORWARDED_FOR"], "198.51.100.4")

    def test_empty_dns_retries_after_empty_ttl(self):
        calls = [0]

        def resolver(_h):
            calls[0] += 1
            return set() if calls[0] == 1 else {"172.18.0.5"}

        env1, now, mw = self._run_filter("172.18.0.5", {"HTTP_CF_CONNECTING_IP": "198.51.100.4"}, resolver)
        self.assertNotIn("HTTP_X_FORWARDED_FOR", env1)
        now[0] = 2.5
        captured = {}
        mw.wsgi_app = lambda e, sr: (captured.update(e) or sr("200 OK", []) or [b"ok"])
        mw({"REMOTE_ADDR": "172.18.0.5", "HTTP_CF_CONNECTING_IP": "198.51.100.4"}, lambda _s, _h: None)
        self.assertEqual(captured["HTTP_X_FORWARDED_FOR"], "198.51.100.4")


if __name__ == "__main__":
    unittest.main()
