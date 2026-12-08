"""Raise CTFd /register and /login per-IP rate limits and guard forwarded headers."""
import inspect
import ipaddress
import os
import socket
import threading
import time

LAN_AUTH_LIMIT = 120
LAN_AUTH_INTERVAL = 60

_STRIPPED_PROXY_HEADERS = (
    "HTTP_X_FORWARDED_FOR",
    "HTTP_X_FORWARDED_PROTO",
    "HTTP_X_FORWARDED_HOST",
    "HTTP_X_FORWARDED_PREFIX",
    "HTTP_CF_CONNECTING_IP",
)


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class TrustedProxyHeaderFilter:
    """Strip or sanitize proxy headers unless REMOTE_ADDR is a trusted proxy container."""

    def __init__(
        self,
        wsgi_app,
        hosts,
        *,
        ttl: float = 30.0,
        empty_ttl: float = 2.0,
        clock=time.monotonic,
        resolver=None,
    ):
        self.wsgi_app = wsgi_app
        self.hosts = tuple(hosts)
        self.ttl = ttl
        self.empty_ttl = empty_ttl
        self.clock = clock
        self._resolver = resolver or self._dns_resolve
        self._lock = threading.Lock()
        self._ips: frozenset[str] = frozenset()
        self._resolved_at: float | None = None

    @staticmethod
    def _dns_resolve(host: str) -> set[str]:
        infos = socket.getaddrinfo(host, None)
        return {info[4][0].split("%", 1)[0] for info in infos}

    def _trusted_ips(self) -> frozenset[str]:
        with self._lock:
            now = self.clock()
            effective_ttl = self.ttl if self._ips else self.empty_ttl
            if self._resolved_at is None or (now - self._resolved_at) >= effective_ttl:
                found: set[str] = set()
                for host in self.hosts:
                    try:
                        found |= set(self._resolver(host))
                    except Exception:
                        pass
                self._ips = frozenset(found)
                self._resolved_at = now
            return self._ips

    def __call__(self, environ, start_response):
        remote = (environ.get("REMOTE_ADDR") or "").strip()
        trusted = self._trusted_ips()
        if remote not in trusted:
            for key in _STRIPPED_PROXY_HEADERS:
                environ.pop(key, None)
            return self.wsgi_app(environ, start_response)

        cf_ip = (environ.get("HTTP_CF_CONNECTING_IP") or "").strip()
        if _valid_ip(cf_ip):
            environ["HTTP_X_FORWARDED_FOR"] = cf_ip
        else:
            chosen = ""
            for part in reversed((environ.get("HTTP_X_FORWARDED_FOR") or "").split(",")):
                candidate = part.strip()
                if candidate and candidate not in trusted and _valid_ip(candidate):
                    chosen = candidate
                    break
            if chosen:
                environ["HTTP_X_FORWARDED_FOR"] = chosen
            else:
                environ.pop("HTTP_X_FORWARDED_FOR", None)

        proto_raw = environ.get("HTTP_X_FORWARDED_PROTO") or ""
        proto = proto_raw.split(",")[-1].strip().lower()
        if proto in ("http", "https"):
            environ["HTTP_X_FORWARDED_PROTO"] = proto
        else:
            environ.pop("HTTP_X_FORWARDED_PROTO", None)

        return self.wsgi_app(environ, start_response)


def load(app):
    from CTFd.utils.decorators import ratelimit
    from CTFd.utils.decorators.visibility import check_registration_visibility

    if "auth.register" in app.view_functions:
        raw_register = inspect.unwrap(app.view_functions["auth.register"])
        app.view_functions["auth.register"] = check_registration_visibility(
            ratelimit(method="POST", limit=LAN_AUTH_LIMIT, interval=LAN_AUTH_INTERVAL)(
                raw_register
            )
        )
    if "auth.login" in app.view_functions:
        raw_login = inspect.unwrap(app.view_functions["auth.login"])
        app.view_functions["auth.login"] = ratelimit(
            method="POST", limit=LAN_AUTH_LIMIT, interval=LAN_AUTH_INTERVAL
        )(raw_login)

    hosts = [h.strip() for h in os.environ.get("TRUSTED_PROXY_HOSTS", "").split(",") if h.strip()]
    if hosts:
        app.wsgi_app = TrustedProxyHeaderFilter(app.wsgi_app, hosts)
