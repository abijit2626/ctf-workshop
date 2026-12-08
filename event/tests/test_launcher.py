import asyncio
import unittest
from unittest import mock

from aiohttp.test_utils import TestClient, TestServer

import _load

launcher = _load.load_launcher()


class FakeRequest:
    def __init__(self, remote, headers=None):
        self.remote = remote
        self.headers = headers or {}


def fake_proxies(*ips):
    async def resolver(_host):
        return set(ips)

    return launcher.TrustedProxies(["proxy"], resolver=resolver)


class RateLimitTests(unittest.TestCase):
    def test_blocks_after_limit(self):
        store = {}
        results = [launcher._rate_limited(store, "k", 0.0, limit=3, window=60) for _ in range(5)]
        self.assertEqual(results, [False, False, False, True, True])

    def test_window_expiry_resets(self):
        store = {}
        for _ in range(3):
            launcher._rate_limited(store, "k", 0.0, limit=3, window=60)
        self.assertFalse(launcher._rate_limited(store, "k", 61.0, limit=3, window=60))

    def test_idle_keys_are_evicted_so_store_stays_bounded(self):
        store = {}
        for i in range(launcher.RATE_STORE_SWEEP_AT + 50):
            launcher._rate_limited(store, f"attacker-{i}", 0.0, limit=10, window=60)
        self.assertGreater(len(store), launcher.RATE_STORE_SWEEP_AT)
        launcher._rate_limited(store, "fresh", 120.0, limit=10, window=60)  # everything above aged out
        self.assertEqual(list(store), ["fresh"])


class ClientIpTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        patcher = mock.patch.object(launcher, "TRUST_PROXY_HEADERS", True)
        patcher.start()
        self.addCleanup(patcher.stop)

    async def test_direct_peer_cannot_forge_headers(self):
        req = FakeRequest("192.168.1.50", {"CF-Connecting-IP": "6.6.6.6", "X-Forwarded-For": "7.7.7.7"})
        self.assertEqual(await launcher._client_ip(req, fake_proxies("172.18.0.5")), "192.168.1.50")

    async def test_trusted_proxy_cf_header_is_used(self):
        req = FakeRequest("172.18.0.5", {"CF-Connecting-IP": "203.0.113.9"})
        self.assertEqual(await launcher._client_ip(req, fake_proxies("172.18.0.5")), "203.0.113.9")

    async def test_invalid_cf_header_is_ignored(self):
        req = FakeRequest("172.18.0.5", {"CF-Connecting-IP": "not-an-ip"})
        self.assertEqual(await launcher._client_ip(req, fake_proxies("172.18.0.5")), "172.18.0.5")

    async def test_xff_uses_rightmost_non_proxy_entry_not_leftmost(self):
        # client forged "6.6.6.6"; Cloudflare appended the real client; nginx appended cloudflared
        req = FakeRequest("172.18.0.7", {"X-Forwarded-For": "6.6.6.6, 203.0.113.9, 172.18.0.5"})
        got = await launcher._client_ip(req, fake_proxies("172.18.0.7", "172.18.0.5"))
        self.assertEqual(got, "203.0.113.9")

    async def test_no_proxies_configured_means_headers_ignored(self):
        req = FakeRequest("172.18.0.5", {"CF-Connecting-IP": "203.0.113.9"})
        self.assertEqual(await launcher._client_ip(req, None), "172.18.0.5")

    async def test_failed_resolution_fails_closed(self):
        async def broken(_host):
            raise OSError("dns down")

        proxies = launcher.TrustedProxies(["proxy"], resolver=broken)
        req = FakeRequest("172.18.0.5", {"CF-Connecting-IP": "203.0.113.9"})
        self.assertEqual(await launcher._client_ip(req, proxies), "172.18.0.5")

    async def test_resolution_is_cached_until_ttl(self):
        calls = []
        now = [0.0]

        async def resolver(host):
            calls.append(host)
            return {"10.0.0.1"}

        proxies = launcher.TrustedProxies(["proxy"], ttl=30, clock=lambda: now[0], resolver=resolver)
        await proxies.ips()
        await proxies.ips()
        self.assertEqual(len(calls), 1)
        now[0] = 31.0
        await proxies.ips()
        self.assertEqual(len(calls), 2)

    async def test_empty_dns_retries_after_short_empty_ttl(self):
        calls = []
        now = [0.0]

        async def resolver(host):
            calls.append(host)
            return set() if len(calls) == 1 else {"10.0.0.2"}

        proxies = launcher.TrustedProxies(["proxy"], ttl=30, empty_ttl=2.0, clock=lambda: now[0], resolver=resolver)
        self.assertEqual(await proxies.ips(), frozenset())
        now[0] = 2.5
        self.assertEqual(await proxies.ips(), frozenset({"10.0.0.2"}))
        self.assertEqual(len(calls), 2)


class FakeSpawner:
    """Mirrors the real spawner contract: sweep() removes every shell not in `keep`."""

    def __init__(self):
        self.alive = {}
        self.sweeps = []

    async def ensure(self, uid, expected_name=None, username=None):
        name = f"ctf-shell-u{uid}-abc123"
        self.alive[name] = uid
        return {"name": name, "auth_header": "Basic x", "created": True}

    async def stop(self, uid):
        for name in [n for n, u in self.alive.items() if u == uid]:
            del self.alive[name]

    async def sweep(self, keep):
        self.sweeps.append(set(keep))
        for name in [n for n in self.alive if n not in keep]:
            del self.alive[name]


async def auth_ok(_cookie):
    return {"id": 1, "name": "x"}


class ReaperRaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_sweep_during_ttyd_boot_does_not_kill_new_shell(self):
        spawner = FakeSpawner()

        async def slow_ready(name):
            await asyncio.sleep(0.2)  # ttyd still booting
            if name not in spawner.alive:
                raise TimeoutError("Terminal did not become ready")

        manager = launcher.ShellManager(spawner, auth_ok, ready_fn=slow_ready)
        starting = asyncio.create_task(manager.ensure_container(1, "cookie", "x"))
        await asyncio.sleep(0.05)
        await manager.reap_once()  # reaper tick lands mid-boot
        name, _auth = await starting
        self.assertIn(name, spawner.sweeps[-1])
        self.assertIn(name, spawner.alive)
        self.assertEqual(manager._starting, {})

    async def test_starting_marker_cleared_when_boot_fails(self):
        spawner = FakeSpawner()

        async def never_ready(_name):
            raise TimeoutError("nope")

        manager = launcher.ShellManager(spawner, auth_ok, ready_fn=never_ready)
        with self.assertRaises(TimeoutError):
            await manager.ensure_container(1, "cookie", "x")
        self.assertEqual(manager._starting, {})
        self.assertEqual(spawner.alive, {})
        await manager.reap_once()
        self.assertEqual(spawner.alive, {})

    async def test_disconnect_ws_does_not_kill_active_replacement_ws(self):
        spawner = FakeSpawner()

        async def fast_ready(_name):
            return

        manager = launcher.ShellManager(spawner, auth_ok, ready_fn=fast_ready)
        await manager.ensure_container(1, "cookie", "x")
        ws1, ws2 = object(), object()
        self.assertTrue(await manager.register_ws(1, ws1))
        self.assertTrue(await manager.register_ws(1, ws2))
        await manager.disconnect_ws(1, ws1)
        self.assertEqual(len(spawner.alive), 1)
        self.assertEqual(manager.sessions[1].active_ws, 1)
        await manager.disconnect_ws(1, ws2)
        self.assertEqual(spawner.alive, {})

    async def test_max_ws_per_user_enforced(self):
        spawner = FakeSpawner()

        async def fast_ready(_name):
            return

        manager = launcher.ShellManager(spawner, auth_ok, ready_fn=fast_ready)
        await manager.ensure_container(1, "cookie", "x")
        for _ in range(launcher.MAX_WS_PER_USER):
            self.assertTrue(await manager.register_ws(1, object()))
        self.assertFalse(await manager.register_ws(1, object()))

    async def test_reap_once_continues_after_single_user_error(self):
        spawner = FakeSpawner()
        orig_stop = spawner.stop

        async def flaky_stop(uid):
            if uid == 1:
                raise RuntimeError("transient error")
            await orig_stop(uid)

        spawner.stop = flaky_stop

        async def expired_auth(_cookie):
            return None

        async def fast_ready(_name):
            return

        manager = launcher.ShellManager(spawner, expired_auth, ready_fn=fast_ready)
        await manager.ensure_container(1, "c1", "u1")
        await manager.ensure_container(2, "c2", "u2")
        await manager.reap_once()
        self.assertNotIn(2, manager.sessions)
        self.assertTrue(spawner.sweeps)


class LoginRateLimitEndToEnd(unittest.IsolatedAsyncioTestCase):
    """POST /shell/login with a different forged CF-Connecting-IP each time."""

    async def _hammer(self, trusted_proxies):
        app = launcher.create_app(spawner=FakeSpawner(), auth_fn=auth_ok, trusted_proxies=trusted_proxies)
        statuses = []
        with mock.patch.object(launcher, "CTFD_URL", "http://127.0.0.1:9"):  # refused instantly
            async with TestClient(TestServer(app)) as client:
                origin = f"http://127.0.0.1:{client.server.port}"
                for i in range(12):
                    resp = await client.post(
                        "/shell/login",
                        data={"name": "victim", "password": "guess"},
                        headers={"Origin": origin, "CF-Connecting-IP": f"198.51.100.{i + 1}"},
                    )
                    statuses.append(resp.status)
        return statuses

    async def test_forged_headers_from_untrusted_peer_still_hit_the_limit(self):
        with mock.patch.object(launcher, "TRUST_PROXY_HEADERS", True):
            statuses = await self._hammer(fake_proxies("172.18.0.5"))  # test peer 127.0.0.1 is not trusted
        self.assertEqual(statuses[-1], 429)
        self.assertEqual(statuses.count(429), 2)  # attempts 11 and 12

    async def test_trusted_proxy_gives_each_real_client_its_own_bucket(self):
        with mock.patch.object(launcher, "TRUST_PROXY_HEADERS", True):
            statuses = await self._hammer(fake_proxies("127.0.0.1"))
        self.assertNotIn(429, statuses)


class HardeningEndpointTests(unittest.IsolatedAsyncioTestCase):
    async def _make_client(self, trusted_proxies=None):
        spawner = FakeSpawner()

        async def fast_ready(_name):
            return

        manager = launcher.ShellManager(spawner, auth_ok, ready_fn=fast_ready)
        app = launcher.create_app(spawner=spawner, auth_fn=auth_ok, manager=manager, trusted_proxies=trusted_proxies)
        return TestClient(TestServer(app))

    async def test_duplicate_session_cookie_is_rejected(self):
        async with await self._make_client() as client:
            origin = f"http://127.0.0.1:{client.server.port}"
            for method, path, hdrs in (
                ("GET", "/shell/", {"Cookie": "session=a; session=b"}),
                ("POST", "/shell/stop", {"Origin": origin, "Cookie": "session=a; session=b"}),
                ("GET", "/shell/term/", {"Cookie": "session=a; session=b"}),
            ):
                resp = await client.request(method, path, headers=hdrs)
                self.assertEqual(resp.status, 403)

    async def test_sec_fetch_site_blocks_cross_site_term(self):
        async with await self._make_client() as client:
            for site in ("cross-site", "same-site"):
                resp = await client.get("/shell/term/", headers={"Cookie": "session=ok", "Sec-Fetch-Site": site})
                self.assertEqual(resp.status, 403)

    async def test_cloudflare_https_origin_allowed_only_from_trusted_proxy(self):
        with mock.patch.object(launcher, "TRUST_PROXY_HEADERS", True):
            async with await self._make_client(fake_proxies("127.0.0.1")) as client:
                https_origin = f"https://127.0.0.1:{client.server.port}"
                resp = await client.post(
                    "/shell/stop",
                    headers={"Origin": https_origin, "X-Forwarded-Proto": "http, https", "Cookie": "session=ok"},
                    allow_redirects=False,
                )
                self.assertEqual(resp.status, 302)
                spoofed = await client.post(
                    "/shell/stop",
                    headers={"Origin": https_origin, "X-Forwarded-Proto": "https, http", "Cookie": "session=ok"},
                    allow_redirects=False,
                )
                self.assertEqual(spoofed.status, 403)

            async with await self._make_client(fake_proxies("172.18.0.5")) as client:
                https_origin = f"https://127.0.0.1:{client.server.port}"
                resp = await client.post(
                    "/shell/stop",
                    headers={"Origin": https_origin, "X-Forwarded-Proto": "https", "Cookie": "session=ok"},
                    allow_redirects=False,
                )
                self.assertEqual(resp.status, 403)


if __name__ == "__main__":
    unittest.main()
