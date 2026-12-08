"""
CTFd-authenticated browser terminal proxy (unprivileged, no Docker socket).

Verifies CTFd session cookies, delegates container lifecycle to the internal
`shell-spawner` service over `spawner-net`, enforces same-origin WebSocket/POST
checks, and reaps stale sessions automatically.
"""
import asyncio
import contextlib
from dataclasses import dataclass, field
import html
import ipaddress
import os
import re
import time
from urllib.parse import urlsplit

import aiohttp
from aiohttp import WSMsgType, web

CTFD_URL = os.environ.get("CTFD_URL", "http://ctfd:8000").rstrip("/")
SPAWNER_URL = os.environ.get("SPAWNER_URL", "http://shell-spawner:7682").rstrip("/")
SPAWNER_SECRET = os.environ.get("SPAWNER_SECRET", "")
DISCONNECT_GRACE_SEC = int(os.environ.get("DISCONNECT_GRACE_SEC", "10"))
IDLE_TIMEOUT_SEC = int(os.environ.get("IDLE_TIMEOUT_SEC", "900"))
MAX_LIFETIME_SEC = int(os.environ.get("MAX_LIFETIME_SEC", "5400"))
REAPER_INTERVAL_SEC = int(os.environ.get("REAPER_INTERVAL_SEC", "30"))
# Forwarded client-IP headers (CF-Connecting-IP / X-Forwarded-For) are only honoured
# when TRUST_PROXY_HEADERS=1 AND the TCP peer is one of TRUSTED_PROXY_HOSTS (comma-
# separated compose service names, e.g. "cloudflared" or "tunnel-proxy"). Port 7681
# stays published to the LAN, so a participant connecting directly must never be able
# to pick their own rate-limit bucket by forging these headers.
TRUST_PROXY_HEADERS = os.environ.get("TRUST_PROXY_HEADERS", "") == "1"
TRUSTED_PROXY_HOSTS = tuple(
    h.strip() for h in os.environ.get("TRUSTED_PROXY_HOSTS", "").split(",") if h.strip()
)
PROXY_DNS_TTL_SEC = float(os.environ.get("PROXY_DNS_TTL_SEC", "30"))

ALLOWED_SUBPATHS = {"", "token", "ws"}
AUTH_ERROR = object()
MAX_WS_PER_USER = 4
STUDENT_NET = ipaddress.ip_network("10.10.10.0/24")  # ctf-lab-net; workspaces never need /shell/login
LOGIN_MAX_ATTEMPTS = 10
LOGIN_IP_MAX_ATTEMPTS = 120
LOGIN_WINDOW_SEC = 60
RATE_STORE_SWEEP_AT = 1024  # drop idle rate-limit keys once a store grows past this many entries


def _evict_stale(store, now, window):
    """Remove keys whose most recent attempt has aged out of the window."""
    stale = [k for k, stamps in store.items() if not stamps or now - stamps[-1] >= window]
    for k in stale:
        del store[k]


def _rate_limited(store, key, now, limit=LOGIN_MAX_ATTEMPTS, window=LOGIN_WINDOW_SEC):
    recent = [t for t in store.get(key, []) if now - t < window]
    limited = len(recent) >= limit
    if not limited:
        recent.append(now)
    store[key] = recent
    if len(store) > RATE_STORE_SWEEP_AT:
        _evict_stale(store, now, window)
    return limited


class CapacityError(Exception):
    """Raised when active student shell containers reach MAX_CONTAINERS."""


@dataclass
class UserSession:
    container_name: str
    auth_header: str
    created_at: float
    last_activity: float
    cookie: str
    active_ws: int = 0
    disconnected_at: float | None = None
    open_websockets: set = field(default_factory=set)


async def wait_for_tcp(host, port=7681, timeout=8.0):
    """Poll until the ttyd TCP socket inside a fresh container accepts connections."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=1.0)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            return
        except (OSError, asyncio.TimeoutError):
            await asyncio.sleep(0.15)
    raise TimeoutError(f"Terminal in {host}:{port} did not become ready")


class HttpSpawnerClient:
    """Async client for the internal hardcoded-policy shell-spawner API."""

    def __init__(self, get_client, base_url=SPAWNER_URL, spawner_secret=SPAWNER_SECRET):
        self._get_client = get_client
        self.base_url = base_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {spawner_secret}"} if spawner_secret else {}

    async def ensure(self, user_id: int, expected_name: str | None = None, username: str | None = None) -> dict:
        payload = {}
        if expected_name:
            payload["expected_name"] = expected_name
        if username:
            payload["username"] = username
        async with self._get_client().post(
            f"{self.base_url}/containers/{user_id}",
            json=payload,
            headers=self._headers,
            timeout=aiohttp.ClientTimeout(total=15),
        ) as resp:
            data = await resp.json()
            if resp.status == 503:
                raise CapacityError(data.get("error", "All terminal slots are currently in use."))
            if resp.status >= 400:
                raise RuntimeError(data.get("error", f"Spawner error {resp.status}"))
            return data

    async def stop(self, user_id: int):
        async with self._get_client().delete(
            f"{self.base_url}/containers/{user_id}",
            headers=self._headers,
            timeout=aiohttp.ClientTimeout(total=10),
        ) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"Spawner delete failed: {resp.status}")

    async def sweep(self, keep_names: set[str]):
        async with self._get_client().post(
            f"{self.base_url}/sweep",
            json={"keep": sorted(keep_names)},
            headers=self._headers,
            timeout=aiohttp.ClientTimeout(total=10),
        ) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"Spawner sweep failed: {resp.status}")


class ShellManager:
    """Tracks active terminal sessions per CTFd user and coordinates reaping."""

    def __init__(
        self,
        spawner,
        auth_fn,
        *,
        ready_fn=None,
        clock=time.monotonic,
        disconnect_grace_sec=DISCONNECT_GRACE_SEC,
        idle_timeout_sec=IDLE_TIMEOUT_SEC,
        max_lifetime_sec=MAX_LIFETIME_SEC,
    ):
        self.spawner = spawner
        self.auth_fn = auth_fn
        self.ready_fn = ready_fn or wait_for_tcp
        self.clock = clock
        self.disconnect_grace_sec = disconnect_grace_sec
        self.idle_timeout_sec = idle_timeout_sec
        self.max_lifetime_sec = max_lifetime_sec
        self.sessions: dict[int, UserSession] = {}
        # Containers that exist but are still waiting for ttyd to accept connections.
        # They are not in `sessions` yet, so reap_once() must not sweep them away.
        self._starting: dict[int, str] = {}
        self._locks: dict[int, asyncio.Lock] = {}

    def _lock_for(self, user_id: int) -> asyncio.Lock:
        lock = self._locks.get(user_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[user_id] = lock
        return lock

    async def ensure_container(self, user_id: int, cookie: str, username: str | None = None) -> tuple[str, str]:
        async with self._lock_for(user_id):
            existing = self.sessions.get(user_id)
            expected_name = existing.container_name if existing is not None else None
            res = await self.spawner.ensure(user_id, expected_name, username=username)
            name = res["name"]
            created = bool(res.get("created"))
            if created:
                self._starting[user_id] = name
                try:
                    await self.ready_fn(name)
                except BaseException:
                    with contextlib.suppress(Exception):
                        await self.spawner.stop(user_id)
                    raise
                finally:
                    self._starting.pop(user_id, None)
                auth_header = res["auth_header"]
                now = self.clock()
                self.sessions[user_id] = UserSession(
                    container_name=name,
                    auth_header=auth_header,
                    created_at=now,
                    last_activity=now,
                    cookie=cookie,
                    disconnected_at=now,
                )
                return name, auth_header

            if existing is None:
                raise RuntimeError("Spawner reused a container with no local session.")
            existing.cookie = cookie
            existing.last_activity = self.clock()
            return existing.container_name, existing.auth_header

    def touch(self, user_id: int):
        session = self.sessions.get(user_id)
        if session is not None:
            session.last_activity = self.clock()

    async def register_ws(self, user_id: int, ws) -> bool:
        async with self._lock_for(user_id):
            session = self.sessions.get(user_id)
            if session is None or session.active_ws >= MAX_WS_PER_USER:
                return False
            session.active_ws += 1
            session.disconnected_at = None
            session.last_activity = self.clock()
            session.open_websockets.add(ws)
            return True

    async def disconnect_ws(self, user_id: int, ws):
        async with self._lock_for(user_id):
            session = self.sessions.get(user_id)
            if session is None:
                return
            if ws in session.open_websockets:
                session.open_websockets.discard(ws)
                session.active_ws = max(0, session.active_ws - 1)
            if session.active_ws == 0:
                await self._stop_locked(user_id)

    async def _stop_locked(self, user_id: int):
        session = self.sessions.pop(user_id, None)
        if session is not None:
            for ws in list(session.open_websockets):
                with contextlib.suppress(Exception):
                    await ws.close()
        await self.spawner.stop(user_id)

    async def stop_container(self, user_id: int):
        async with self._lock_for(user_id):
            await self._stop_locked(user_id)

    async def reap_once(self):
        now = self.clock()
        for user_id, session in list(self.sessions.items()):
            try:
                authed = await self.auth_fn(session.cookie)
                if authed is None:
                    await self.stop_container(user_id)
                elif (
                    session.active_ws == 0
                    and session.disconnected_at is not None
                    and (now - session.disconnected_at) > self.disconnect_grace_sec
                ):
                    await self.stop_container(user_id)
                elif (now - session.last_activity) > self.idle_timeout_sec:
                    await self.stop_container(user_id)
                elif (now - session.created_at) > self.max_lifetime_sec:
                    await self.stop_container(user_id)
            except Exception:
                continue

        keep = {s.container_name for s in self.sessions.values()}
        keep.update(self._starting.values())
        await self.spawner.sweep(keep)


def _has_duplicate_session_cookie(cookie_header: str) -> bool:
    count = 0
    for part in cookie_header.split(";"):
        name = part.strip().split("=", 1)[0].strip()
        if name == "session":
            count += 1
            if count > 1:
                return True
    return False


async def _check_same_origin(request, proxies=None):
    origin = request.headers.get("Origin", "")
    parsed = urlsplit(origin)
    if (
        not origin
        or parsed.scheme.lower() not in ("http", "https")
        or parsed.netloc.lower() != request.host.lower()
    ):
        raise web.HTTPForbidden(text="Cross-origin request blocked.")
    expected_scheme = (request.scheme or "http").lower()
    if TRUST_PROXY_HEADERS and proxies is not None:
        trusted = await proxies.ips()
        if (request.remote or "") in trusted:
            proto = request.headers.get("X-Forwarded-Proto", "").split(",")[-1].strip().lower()
            if proto in ("http", "https"):
                expected_scheme = proto
    if parsed.scheme.lower() != expected_scheme:
        raise web.HTTPForbidden(text="Cross-origin request blocked.")


class TrustedProxies:
    """Resolves the compose service names allowed to vouch for a client IP (cached)."""

    def __init__(self, hosts, *, ttl=PROXY_DNS_TTL_SEC, empty_ttl=2.0, clock=time.monotonic, resolver=None):
        self.hosts = tuple(hosts)
        self.ttl = ttl
        self.empty_ttl = empty_ttl
        self.clock = clock
        self._resolver = resolver or self._dns_resolve
        self._ips: frozenset = frozenset()
        self._resolved_at: float | None = None

    @staticmethod
    async def _dns_resolve(host):
        infos = await asyncio.get_running_loop().getaddrinfo(host, None)
        return {info[4][0].split("%", 1)[0] for info in infos}

    async def ips(self):
        now = self.clock()
        effective_ttl = self.ttl if self._ips else self.empty_ttl
        if self._resolved_at is None or (now - self._resolved_at) >= effective_ttl:
            found = set()
            for host in self.hosts:
                with contextlib.suppress(Exception):
                    found |= set(await self._resolver(host))
            self._ips = frozenset(found)  # fail closed: nothing resolved -> nothing trusted
            self._resolved_at = now
        return self._ips


def _valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


async def _client_ip(request, proxies=None):
    """Rate-limit identity for a request.

    Forwarded headers are used only when the direct TCP peer is a configured trusted
    proxy; anyone else (e.g. a LAN participant hitting the published port) is
    identified by their socket address regardless of what headers they send.
    """
    remote = request.remote or ""
    if not (TRUST_PROXY_HEADERS and proxies is not None):
        return remote
    trusted = await proxies.ips()
    if remote not in trusted:
        return remote
    cf_ip = request.headers.get("CF-Connecting-IP", "").strip()
    if _valid_ip(cf_ip):
        return cf_ip
    # X-Forwarded-For is appended to hop by hop, so only the right-hand entries are
    # trustworthy: walk right-to-left past our own proxies; the first other address is
    # the client. Left-hand entries are whatever the client chose to send.
    for part in reversed(request.headers.get("X-Forwarded-For", "").split(",")):
        candidate = part.strip()
        if candidate and candidate not in trusted:
            return candidate if _valid_ip(candidate) else remote
    return remote


def _page_shell(title, body):
    return web.Response(
        text=(
            "<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>{title}</title>"
            "<style>"
            "body{margin:0;font-family:sans-serif;background:#111;color:#eee;height:100vh;display:flex;flex-direction:column}"
            "header{display:flex;gap:16px;align-items:center;padding:8px 14px;background:#1e1e1e;border-bottom:1px solid #333;font-size:14px}"
            "header .grow{margin-left:auto} code{background:#2a2a2a;padding:2px 6px;border-radius:4px}"
            "a.btn,button{background:#2d6cdf;color:#fff;border:0;padding:6px 12px;border-radius:4px;cursor:pointer;text-decoration:none;font-size:13px}"
            "button.stop{background:#b83232} iframe{border:0;flex:1;width:100%;height:100%}"
            ".card{max-width:480px;margin:80px auto;padding:24px;background:#1b1b1b;border:1px solid #333;border-radius:8px}"
            "label{display:block;margin:10px 0 4px;font-size:13px}"
            "input{width:100%;box-sizing:border-box;padding:8px;background:#111;color:#eee;border:1px solid #444;border-radius:4px}"
            ".err{color:#ff6b6b;font-size:13px} .muted{color:#aaa;font-size:13px;margin-top:14px} .muted a{color:#6ea8fe}"
            "</style></head><body>"
            f"{body}</body></html>"
        ),
        content_type="text/html",
    )


def _ctfd_url(request, path="/login"):
    host = request.host.split(":")[0] or "localhost"
    if request.url.port in (None, 80, 443):
        return path
    return f"http://{host}:8000{path}"


def _extract_nonce(page_html):
    for pat in (
        r'<input[^>]*name=["\']nonce["\'][^>]*value=["\']([^"\']+)["\']',
        r'<input[^>]*value=["\']([^"\']+)["\'][^>]*name=["\']nonce["\']',
    ):
        m = re.search(pat, page_html)
        if m:
            return m.group(1)
    return None


def _login_page(request, error=""):
    reg_href = html.escape(_ctfd_url(request, "/register"))
    err_html = f"<p class='err'>{html.escape(error)}</p>" if error else ""
    return _page_shell(
        "TinkerHub CTF Terminal",
        "<div class='card'><h2>Sign in required</h2>"
        "<p>Log in with your CTFd account to start your personal terminal.</p>"
        f"{err_html}"
        "<form method='post' action='/shell/login'>"
        "<label>Username or Email<input name='name' required autofocus autocomplete='username'></label>"
        "<label>Password<input name='password' type='password' required autocomplete='current-password'></label>"
        "<p style='margin-top:16px'><button type='submit'>Sign in</button></p>"
        "</form>"
        f"<p class='muted'>No account yet? <a href='{reg_href}'>Register on CTFd</a></p>"
        "</div>",
    )


async def _relay_ws(src, dst, on_msg):
    async for msg in src:
        on_msg()
        if msg.type == WSMsgType.TEXT:
            await dst.send_str(msg.data)
        elif msg.type == WSMsgType.BINARY:
            await dst.send_bytes(msg.data)
        elif msg.type in (WSMsgType.CLOSE, WSMsgType.ERROR):
            break


def create_app(*, spawner=None, auth_fn=None, manager=None, trusted_proxies=None):
    if trusted_proxies is None and TRUST_PROXY_HEADERS and TRUSTED_PROXY_HOSTS:
        trusted_proxies = TrustedProxies(TRUSTED_PROXY_HOSTS)

    @web.middleware
    async def security_headers(request, handler):
        try:
            resp = await handler(request)
        except web.HTTPException as exc:
            resp = exc
        if not getattr(resp, "prepared", False):
            resp.headers["X-Frame-Options"] = "SAMEORIGIN"
            resp.headers["Content-Security-Policy"] = "frame-ancestors 'self'"
            resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    app = web.Application(middlewares=[security_headers])
    login_attempts: dict[tuple[str, str], list[float]] = {}
    login_ip_attempts: dict[str, list[float]] = {}

    async def default_auth(cookie):
        if not cookie:
            return None
        try:
            async with app["http_client"].get(
                f"{CTFD_URL}/api/v1/users/me",
                headers={"Cookie": cookie},
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=3),
            ) as resp:
                if resp.status in (401, 403) or (
                    resp.status in (301, 302, 303, 307, 308)
                    and "/login" in resp.headers.get("Location", "")
                ):
                    return None
                if resp.status != 200:
                    return AUTH_ERROR
                payload = await resp.json()
                data = payload.get("data") if isinstance(payload, dict) else None
                if payload.get("success") and isinstance(data, dict) and data.get("id"):
                    return {"id": int(data["id"]), "name": str(data.get("name", "player"))}
                return None
        except Exception:
            return AUTH_ERROR

    auth = auth_fn or default_auth
    if manager is None:
        spawner_client = spawner or HttpSpawnerClient(lambda: app["http_client"])
        manager = ShellManager(spawner_client, auth)

    app["manager"] = manager

    async def healthz(_request):
        return web.json_response({"status": "ok"})

    async def redirect_root(_request):
        raise web.HTTPFound("/shell/")

    async def shell_home(request):
        cookie = request.headers.get("Cookie", "")
        if _has_duplicate_session_cookie(cookie):
            raise web.HTTPForbidden(text="Duplicate session cookie rejected.")
        user = await auth(cookie)
        if user is AUTH_ERROR:
            return _page_shell(
                "TinkerHub CTF Terminal",
                "<div class='card'><h2>CTFd temporarily busy</h2>"
                "<p>Could not verify your session right now. Please refresh in a few seconds.</p></div>",
            )
        if not isinstance(user, dict):
            return _login_page(request)
        if request.query.get("stopped") == "1":
            return _page_shell(
                "Terminal Stopped",
                "<div class='card'><h2>Terminal stopped</h2>"
                "<p>Your temporary workspace container was removed.</p>"
                "<p><a class='btn' href='/shell/'>Start Terminal</a></p></div>",
            )
        uname = html.escape(user["name"])
        return _page_shell(
            "TinkerHub CTF Terminal",
            f"<header><strong>{uname}</strong>"
            "<span>Target: <code>10.10.10.10</code></span>"
            "<span>Files: <code>/challenges</code></span>"
            "<form class='grow' method='post' action='/shell/stop'>"
            "<button class='stop' type='submit'>Stop Terminal</button></form></header>"
            "<iframe src='/shell/term/'></iframe>",
        )

    async def shell_login(request):
        await _check_same_origin(request, trusted_proxies)
        remote = request.remote or ""
        try:
            from_student_shell = ipaddress.ip_address(remote) in STUDENT_NET
        except ValueError:
            from_student_shell = False
        if from_student_shell:
            raise web.HTTPForbidden(text="Log in from your own browser, not from the workspace.")
        form = await request.post()
        name = str(form.get("name", "")).strip()
        password = str(form.get("password", ""))
        if not name or not password:
            return _login_page(request, "Enter your CTFd username and password.")
        now = time.monotonic()
        rl_ip = await _client_ip(request, trusted_proxies)
        if _rate_limited(login_ip_attempts, rl_ip, now, limit=LOGIN_IP_MAX_ATTEMPTS) or _rate_limited(
            login_attempts, (rl_ip, name.lower()), now, limit=LOGIN_MAX_ATTEMPTS
        ):
            resp = _login_page(request, "Too many login attempts. Wait a minute and try again.")
            resp.set_status(429)
            return resp
        try:
            async with app["http_client"].get(
                f"{CTFD_URL}/login",
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=5),
            ) as init_resp:
                init_html = await init_resp.text()
                init_cookies = init_resp.headers.getall("Set-Cookie", [])
            nonce = _extract_nonce(init_html)
            if not nonce or not init_cookies:
                return _page_shell(
                    "TinkerHub CTF Terminal",
                    "<div class='card'><h2>CTFd temporarily busy</h2>"
                    "<p>Could not start login right now. Please refresh in a few seconds.</p></div>",
                )
            cookie_hdr = "; ".join(c.split(";", 1)[0] for c in init_cookies)
            async with app["http_client"].post(
                f"{CTFD_URL}/login",
                headers={"Cookie": cookie_hdr},
                data={"name": name, "password": password, "nonce": nonce, "_submit": "Submit"},
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=5),
            ) as login_resp:
                if login_resp.status in (301, 302, 303, 307, 308):
                    out = web.Response(status=302, headers={"Location": "/shell/"})
                    for sc in login_resp.headers.getall("Set-Cookie", []) or init_cookies:
                        out.headers.add("Set-Cookie", sc)
                    return out
                if login_resp.status == 200:
                    return _login_page(request, "Invalid username or password.")
                return _page_shell(
                    "TinkerHub CTF Terminal",
                    "<div class='card'><h2>CTFd temporarily busy</h2>"
                    "<p>Could not verify your login right now. Please try again.</p></div>",
                )
        except Exception:
            return _page_shell(
                "TinkerHub CTF Terminal",
                "<div class='card'><h2>CTFd temporarily busy</h2>"
                "<p>Could not reach CTFd right now. Please try again.</p></div>",
            )

    async def shell_stop(request):
        await _check_same_origin(request, trusted_proxies)
        cookie = request.headers.get("Cookie", "")
        if _has_duplicate_session_cookie(cookie):
            raise web.HTTPForbidden(text="Duplicate session cookie rejected.")
        user = await auth(cookie)
        if user is AUTH_ERROR:
            raise web.HTTPServiceUnavailable(text="CTFd temporarily unavailable.")
        if not isinstance(user, dict):
            raise web.HTTPUnauthorized(text="Sign in to CTFd first.")
        await manager.stop_container(user["id"])
        raise web.HTTPFound("/shell/?stopped=1")

    async def redirect_term(_request):
        raise web.HTTPFound("/shell/term/")

    async def proxy_term(request):
        subpath = request.match_info.get("subpath", "")
        if subpath not in ALLOWED_SUBPATHS:
            raise web.HTTPNotFound()

        fetch_site = request.headers.get("Sec-Fetch-Site", "").strip().lower()
        if fetch_site in ("same-site", "cross-site"):
            raise web.HTTPForbidden(text="Cross-origin terminal request blocked.")

        is_ws = request.headers.get("Upgrade", "").lower() == "websocket"
        if is_ws:
            await _check_same_origin(request, trusted_proxies)

        cookie = request.headers.get("Cookie", "")
        if _has_duplicate_session_cookie(cookie):
            raise web.HTTPForbidden(text="Duplicate session cookie rejected.")
        user = await auth(cookie)
        if user is AUTH_ERROR:
            raise web.HTTPServiceUnavailable(text="CTFd temporarily unavailable.")
        if not isinstance(user, dict):
            raise web.HTTPUnauthorized(text="Sign in to CTFd first.")

        try:
            name, auth_header = await manager.ensure_container(
                user["id"], cookie, username=user["name"]
            )
        except CapacityError as e:
            raise web.HTTPServiceUnavailable(text=str(e))
        except TimeoutError as e:
            raise web.HTTPGatewayTimeout(text=str(e))

        qs = f"?{request.query_string}" if request.query_string else ""
        upstream_headers = {"Authorization": auth_header}

        if is_ws:
            ws_client = web.WebSocketResponse(protocols=("tty",), heartbeat=30)
            if not await manager.register_ws(user["id"], ws_client):
                raise web.HTTPTooManyRequests(text="Too many open terminal tabs.")
            try:
                await ws_client.prepare(request)
                async with app["http_client"].ws_connect(
                    f"ws://{name}:7681/{subpath}{qs}",
                    headers=upstream_headers,
                    protocols=("tty",),
                    heartbeat=30,
                ) as ws_upstream:
                    t1 = asyncio.create_task(
                        _relay_ws(ws_client, ws_upstream, lambda: manager.touch(user["id"]))
                    )
                    t2 = asyncio.create_task(
                        _relay_ws(ws_upstream, ws_client, lambda: manager.touch(user["id"]))
                    )
                    _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
                    for task in pending:
                        task.cancel()
                with contextlib.suppress(Exception):
                    await ws_client.close()
            finally:
                await manager.disconnect_ws(user["id"], ws_client)
            return ws_client

        async with app["http_client"].request(
            request.method,
            f"http://{name}:7681/{subpath}{qs}",
            headers=upstream_headers,
            timeout=aiohttp.ClientTimeout(total=10),
        ) as resp:
            body = await resp.read()
            ctype = resp.headers.get("Content-Type", "application/octet-stream").split(";")[0]
            return web.Response(status=resp.status, body=body, content_type=ctype)

    app.router.add_get("/healthz", healthz)
    app.router.add_get("/", redirect_root)
    app.router.add_get("/shell", redirect_root)
    app.router.add_get("/shell/", shell_home)
    app.router.add_post("/shell/login", shell_login)
    app.router.add_post("/shell/stop", shell_stop)
    app.router.add_get("/shell/term", redirect_term)
    app.router.add_get("/shell/term/{subpath:.*}", proxy_term)

    async def start_background(app):
        # Disable cookie persistence on the shared proxy client so CTFd's Set-Cookie
        # responses (e.g. anonymous 302 sessions) never overwrite caller cookies.
        app["http_client"] = aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar())

        async def loop():
            while True:
                with contextlib.suppress(Exception):
                    await manager.reap_once()
                await asyncio.sleep(REAPER_INTERVAL_SEC)

        app["reaper_task"] = asyncio.create_task(loop())

    async def cleanup(app):
        task = app.get("reaper_task")
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        client = app.get("http_client")
        if client is not None:
            await client.close()

    app.on_startup.append(start_background)
    app.on_cleanup.append(cleanup)
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host="0.0.0.0", port=7681)
