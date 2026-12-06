#!/usr/bin/env python3
"""
Concurrent workshop load test for TinkerHub CTF (defaults to 45 simulated users).

Tests webapp (:5000), recon ports (2121, 9200, 7331, 2100, 4444, 8080),
CTFd (:8000), and shell-launcher (:7681), reporting per-component latency
percentiles, error rates, host memory impact, and likely bottlenecks.

Usage:
    python3 loadtest.py --users 45
    python3 loadtest.py --users 45 --with-ctfd-users
    python3 loadtest.py --users 45 --with-ctfd-users --with-shells
"""
import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import getpass
import http.cookiejar
import json
import math
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
RECON_PORTS = (2121, 9200, 7331, 2100, 4444, 8080)

P95_THRESHOLDS_MS = {
    "webapp": 500.0,
    "recon": 500.0,
    "ctfd": 1000.0,
    "ctfd_register": 2000.0,
    "ctfd_submit": 1500.0,
    "shell_launcher": 1000.0,
    "shell_spawn": 5000.0,
    "shell_ws": 5000.0,
    "shell_stop": 3000.0,
}

REALISTIC_FLAGS = (
    ("Diagnostics Port", "flag{n3tw0rk_r3c0n_1s_ez}"),
    ("Company Announcements", "flag{v13w_s0urc3_ftw}"),
)

SHELL_WORKLOAD_CMD = (
    "nmap -sT -p 2000-9300 10.10.10.10 >/dev/null 2>&1; "
    "strings /challenges/01_strings.png | grep -q flag; "
    "exiftool /challenges/02_exif.jpg >/dev/null 2>&1; "
    "python3 -c \"from PIL import Image; img=Image.open('/challenges/04_lsb.png').convert('RGB'); "
    "px=list(img.getdata()); print('done', len(px))\"\n"
)


def read_mem_available_mb():
    """Return host MemAvailable in MiB from /proc/meminfo, or None if unavailable."""
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    kb = int(line.split()[1])
                    return round(kb / 1024.0, 1)
    except OSError:
        pass
    return None


def read_cpu_jiffies():
    """Return (total, idle) jiffies from /proc/stat, or None if unavailable."""
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            parts = f.readline().split()
            if parts and parts[0] == "cpu":
                vals = [int(x) for x in parts[1:]]
                idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                return sum(vals), idle
    except OSError:
        pass
    return None


def _parse_mem_mib(token):
    m = re.match(r"^\s*([0-9.]+)\s*([KMG]?i?B)\s*$", token, re.I)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit.startswith("k"):
        return val / 1024.0
    if unit.startswith("m"):
        return val
    if unit.startswith("g"):
        return val * 1024.0
    return val / (1024.0 * 1024.0)


def summarize_docker_stats(raw_stats):
    """Return (shell_count, total_cpu_pct, total_mem_mib) from formatted docker stats."""
    if not raw_stats:
        return 0, 0.0, 0.0
    shells = 0
    total_cpu = 0.0
    total_mem = 0.0
    for line in raw_stats.splitlines():
        cols = line.split("\t")
        if len(cols) < 3:
            continue
        if cols[0].startswith("ctf-shell-"):
            shells += 1
        try:
            total_cpu += float(cols[1].rstrip("%"))
        except ValueError:
            pass
        mem_used = cols[2].split("/")[0].strip()
        total_mem += _parse_mem_mib(mem_used)
    return shells, round(total_cpu, 1), round(total_mem, 1)


def sample_docker_stats():
    """Return formatted `docker stats --no-stream` output if accessible, else None."""
    try:
        res = subprocess.run(
            [
                "docker",
                "stats",
                "--no-stream",
                "--format",
                "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.PIDs}}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass
    return None


def percentiles(values):
    """Return (p50, p95, max_ms) in milliseconds for a list of floats."""
    if not values:
        return 0.0, 0.0, 0.0
    ordered = sorted(values)
    n = len(ordered)
    p50 = ordered[int(0.50 * (n - 1))]
    p95 = ordered[min(n - 1, math.ceil(0.95 * n) - 1)]
    return round(p50, 1), round(p95, 1), round(ordered[-1], 1)


class MetricsRecorder:
    """Thread-safe collector for per-component latency and error counts."""

    def __init__(self):
        self._lock = threading.Lock()
        self._data = {}

    def _bucket(self, component):
        bucket = self._data.get(component)
        if bucket is None:
            bucket = {"ok": 0, "err": 0, "latencies": [], "errors": Counter()}
            self._data[component] = bucket
        return bucket

    def record(self, component, ok, duration_ms, error_msg=None):
        with self._lock:
            b = self._bucket(component)
            b["latencies"].append(duration_ms)
            if ok:
                b["ok"] += 1
            else:
                b["err"] += 1
                if error_msg:
                    b["errors"][error_msg] += 1

    def snapshot(self):
        with self._lock:
            out = {}
            for comp, b in self._data.items():
                p50, p95, mx = percentiles(b["latencies"])
                out[comp] = {
                    "total": b["ok"] + b["err"],
                    "ok": b["ok"],
                    "err": b["err"],
                    "p50": p50,
                    "p95": p95,
                    "max": mx,
                    "errors": b["errors"].most_common(5),
                }
            return out


def timed_call(recorder, component, fn):
    t0 = time.perf_counter()
    try:
        fn()
        recorder.record(component, True, (time.perf_counter() - t0) * 1000.0)
        return True
    except Exception as e:
        msg = f"{type(e).__name__}: {str(e)[:120]}"
        recorder.record(component, False, (time.perf_counter() - t0) * 1000.0, msg)
        return False


def _http_req(opener, url, *, method="GET", data=None, headers=None, timeout=10):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    with opener.open(req, timeout=timeout) as resp:
        body = resp.read()
        return resp.status, resp.geturl(), body


def _extract_nonce(html_text):
    for pat in (
        r'<input[^>]*name=["\']nonce["\'][^>]*value=["\']([^"\']+)["\']',
        r'<input[^>]*value=["\']([^"\']+)["\'][^>]*name=["\']nonce["\']',
        r'csrfNonce["\']?\s*:\s*["\']([0-9a-fA-F]+)["\']',
    ):
        m = re.search(pat, html_text)
        if m:
            return m.group(1)
    raise RuntimeError("CSRF nonce not found")


def _tcp_exchange(host, port, send_lines=(), read_timeout=3):
    with socket.create_connection((host, port), timeout=5) as s:
        s.settimeout(read_timeout)
        buf = b""
        if not send_lines:
            while True:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
            return buf.decode("utf-8", errors="replace")

        try:
            buf += s.recv(4096)
        except socket.timeout:
            pass
        for line in send_lines:
            s.sendall(line.encode("utf-8"))
            time.sleep(0.05)
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    if len(chunk) < 4096:
                        break
            except socket.timeout:
                pass
        return buf.decode("utf-8", errors="replace")


def run_webapp_round(recorder, base_url, opener):
    checks = [
        ("GET", "/", None, None),
        ("GET", "/ch1", None, None),
        ("GET", "/robots.txt", None, None),
        ("GET", "/internal-9f3a2c", None, None),
        ("GET", "/ch3", None, None),
        ("GET", "/ch4", None, None),
        ("GET", "/ch4/api/status", None, None),
        ("GET", "/ch5", None, None),
        ("GET", "/ch6", None, {"Cookie": "role=admin"}),
        ("GET", "/ch7/profile?user_id=87", None, None),
        ("POST", "/login", urllib.parse.urlencode({"username": "admin", "password": "wrong"}).encode(), None),
        (
            "POST",
            "/login",
            urllib.parse.urlencode({"username": "admin' OR '1'='1' -- ", "password": "x"}).encode(),
            None,
        ),
        ("GET", "/ch9/search?q=workshop", None, None),
        ("GET", "/static/challenges/05_team_offsite.png", None, None),
    ]
    for method, path, data, headers in checks:
        def call(m=method, p=path, d=data, h=headers):
            status, _, body = _http_req(opener, base_url + p, method=m, data=d, headers=h)
            if status != 200 or not body:
                raise RuntimeError(f"{m} {p} returned status={status} len={len(body)}")

        timed_call(recorder, "webapp", call)


def run_recon_round(recorder, host):
    def check_7331():
        out = _tcp_exchange(host, 7331)
        if "flag{" not in out:
            raise RuntimeError("missing flag on 7331")

    def check_9200():
        out = _tcp_exchange(host, 9200)
        if "tinkercorp" not in out:
            raise RuntimeError("missing banner on 9200")

    def check_2121():
        out = _tcp_exchange(host, 2121)
        if "220" not in out:
            raise RuntimeError("missing banner on 2121")

    def check_2100():
        out = _tcp_exchange(
            host,
            2100,
            ["USER anonymous\r\n", "PASS x\r\n", "LIST\r\n", "RETR flag.txt\r\n", "QUIT\r\n"],
        )
        if "flag{" not in out:
            raise RuntimeError("missing FTP flag on 2100")

    def check_4444():
        out = _tcp_exchange(host, 4444, ["OPEN SESAME\n"])
        if "flag{" not in out:
            raise RuntimeError("missing phrase flag on 4444")

    def check_8080():
        with socket.create_connection((host, 8080), timeout=5) as s:
            s.settimeout(3)
            s.sendall(b"GET / HTTP/1.1\r\nHost: internal.tinkercorp.lab\r\n\r\n")
            buf = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
        if b"flag{" not in buf:
            raise RuntimeError("missing host-header flag on 8080")

    for fn in (check_7331, check_9200, check_2121, check_2100, check_4444, check_8080):
        timed_call(recorder, "recon", fn)


class CTFdAdmin:
    """Creates and cleans up temporary loadtest/stress CTFd accounts."""

    def __init__(self, base_url, admin_password, admin_user="admin"):
        self.base_url = base_url.rstrip("/")
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )
        _, _, login_html = _http_req(self.opener, f"{self.base_url}/login")
        nonce = _extract_nonce(login_html.decode("utf-8", errors="replace"))
        form = urllib.parse.urlencode(
            {"name": admin_user, "password": admin_password, "nonce": nonce, "_submit": "Submit"}
        ).encode()
        _http_req(self.opener, f"{self.base_url}/login", method="POST", data=form)
        admin_url, _, admin_html = _http_req(self.opener, f"{self.base_url}/admin")
        if "/login" in admin_url:
            raise RuntimeError("CTFd admin login failed (wrong username/password or not an admin)")
        m = re.search(r'csrfNonce["\']?\s*:\s*["\']([0-9a-fA-F]+)["\']', admin_html.decode("utf-8", errors="replace"))
        if not m:
            raise RuntimeError("CTFd admin login failed (could not read admin csrfNonce)")
        self.csrf_nonce = m.group(1)

    def api(self, method, path, payload=None):
        headers = {"CSRF-Token": self.csrf_nonce}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        _, _, raw = _http_req(self.opener, f"{self.base_url}{path}", method=method, data=data, headers=headers)
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        if not parsed.get("success", True):
            raise RuntimeError(f"CTFd API error {method} {path}: {raw[:200]}")
        return parsed

    def create_temp_users(self, count):
        users = []
        prefix = f"loadtest_{secrets.token_hex(2)}"
        for idx in range(1, count + 1):
            name = f"{prefix}_{idx:02d}"
            password = f"Lt-{secrets.token_hex(6)}"
            created = self.api(
                "POST",
                "/api/v1/users",
                {
                    "name": name,
                    "email": f"{name}@loadtest.invalid",
                    "password": password,
                    "type": "user",
                    "verified": True,
                    "hidden": True,
                    "banned": False,
                },
            )["data"]
            users.append({"id": created["id"], "name": name, "password": password})
        return users

    def delete_temp_users(self, users):
        for user in users:
            try:
                self.api("DELETE", f"/api/v1/users/{user['id']}")
            except Exception as e:
                print(f"Warning: failed to delete temp user {user['name']}: {e}", file=sys.stderr)

    def delete_users_by_prefix(self, prefix):
        matches = []
        page = 1
        q = urllib.parse.quote(prefix)
        while True:
            res = self.api("GET", f"/api/v1/users?q={q}&per_page=100&page={page}")
            rows = res.get("data", [])
            if not rows:
                break
            for u in rows:
                if str(u.get("name", "")).startswith(prefix):
                    matches.append({"id": u["id"], "name": u["name"]})
            meta = res.get("meta", {}).get("pagination", {})
            if not meta.get("next"):
                break
            page += 1
        self.delete_temp_users(matches)
        return len(matches)


def login_ctfd_user(opener, ctfd_url, username, password):
    _, _, login_html = _http_req(opener, f"{ctfd_url}/login", timeout=10)
    nonce = _extract_nonce(login_html.decode("utf-8", errors="replace"))
    form = urllib.parse.urlencode(
        {"name": username, "password": password, "nonce": nonce, "_submit": "Submit"}
    ).encode()
    status, final_url, _ = _http_req(opener, f"{ctfd_url}/login", method="POST", data=form, timeout=10)
    if status != 200 or "/login" in final_url:
        raise RuntimeError(f"CTFd login failed for {username} (landed on {final_url})")


def register_ctfd_user(opener, ctfd_url, username, email, password):
    _, _, reg_html = _http_req(opener, f"{ctfd_url}/register", timeout=10)
    nonce = _extract_nonce(reg_html.decode("utf-8", errors="replace"))
    form = urllib.parse.urlencode(
        {
            "name": username,
            "email": email,
            "password": password,
            "nonce": nonce,
            "_submit": "Submit",
        }
    ).encode()
    status, final_url, _ = _http_req(opener, f"{ctfd_url}/register", method="POST", data=form, timeout=30)
    if status != 200 or "/register" in final_url or "/login" in final_url:
        raise RuntimeError(f"CTFd registration failed for {username} (landed on {final_url})")


def fetch_challenges_and_csrf(opener, ctfd_url):
    _, _, html_bytes = _http_req(opener, f"{ctfd_url}/challenges", timeout=10)
    csrf = _extract_nonce(html_bytes.decode("utf-8", errors="replace"))
    _, _, raw = _http_req(opener, f"{ctfd_url}/api/v1/challenges", timeout=10)
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    if not parsed.get("success", True):
        raise RuntimeError("CTFd /api/v1/challenges returned error")
    chal_map = {c["name"]: c["id"] for c in parsed.get("data", [])}
    return csrf, chal_map


def submit_flag(opener, ctfd_url, csrf_nonce, chal_id, flag_str):
    payload = json.dumps({"challenge_id": chal_id, "submission": flag_str}).encode("utf-8")
    headers = {"CSRF-Token": csrf_nonce, "Content-Type": "application/json"}
    _, _, raw = _http_req(
        opener,
        f"{ctfd_url}/api/v1/challenges/attempt",
        method="POST",
        data=payload,
        headers=headers,
        timeout=10,
    )
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    st = parsed.get("data", {}).get("status")
    if not parsed.get("success") or st not in ("correct", "already_solved"):
        raise RuntimeError(f"Flag submission unexpected result: {raw[:160]}")


def _ws_encode_frame(opcode, payload):
    """Build a masked RFC 6455 client frame."""
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(header) + mask + masked


def open_ttyd_ws(host, port, cookie_jar, token=""):
    """Open a ttyd WebSocket session and kick off real CLI workshop tools."""
    cookie_hdr = "; ".join(f"{c.name}={c.value}" for c in cookie_jar)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET /shell/term/ws HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Origin: http://{host}:{port}\r\n"
        f"Cookie: {cookie_hdr}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Protocol: tty\r\n\r\n"
    ).encode("utf-8")

    s = socket.create_connection((host, port), timeout=10)
    try:
        s.settimeout(10)
        s.sendall(req)
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = s.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket closed before handshake")
            resp += chunk
        status_line = resp.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
        if " 101 " not in status_line:
            raise RuntimeError(f"WebSocket upgrade failed: {status_line}")

        init_msg = json.dumps({"AuthToken": token, "columns": 80, "rows": 24}).encode("utf-8")
        s.sendall(_ws_encode_frame(0x1, init_msg))
        s.sendall(_ws_encode_frame(0x2, b"0" + SHELL_WORKLOAD_CMD.encode("utf-8")))
        s.setblocking(False)
        return s
    except Exception:
        s.close()
        raise


def realistic_user_up(user_idx, prefix, args, recorder):
    web_base = f"http://{args.host}:5000"
    ctfd_base = f"http://{args.host}:8000"
    shell_base = f"http://{args.host}:7681"
    username = f"{prefix}_{user_idx + 1:02d}"
    email = f"{username}@stress.invalid"
    password = f"Stress-{secrets.token_hex(6)}"

    web_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    ctfd_jar = http.cookiejar.CookieJar()
    ctfd_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(ctfd_jar))

    reg_ok = timed_call(
        recorder,
        "ctfd_register",
        lambda: register_ctfd_user(ctfd_opener, ctfd_base, username, email, password),
    )

    chal_state = {}
    if reg_ok:
        def load_chals():
            csrf, cmap = fetch_challenges_and_csrf(ctfd_opener, ctfd_base)
            chal_state["csrf"] = csrf
            chal_state["map"] = cmap

        timed_call(recorder, "ctfd", load_chals)

    for _ in range(args.rounds):
        run_webapp_round(recorder, web_base, web_opener)
        run_recon_round(recorder, args.host)

    if reg_ok and "csrf" in chal_state:
        for title, flag_val in REALISTIC_FLAGS:
            cid = chal_state["map"].get(title)
            if cid is not None:
                timed_call(
                    recorder,
                    "ctfd_submit",
                    lambda c=cid, fl=flag_val: submit_flag(ctfd_opener, ctfd_base, chal_state["csrf"], c, fl),
                )
        timed_call(recorder, "ctfd", lambda: _http_req(ctfd_opener, f"{ctfd_base}/scoreboard", timeout=10))

        token_box = [""]

        def open_shell():
            status, _, body = _http_req(ctfd_opener, f"{shell_base}/shell/", timeout=10)
            if status != 200 or b"iframe" not in body:
                raise RuntimeError(f"/shell/ did not render terminal iframe (status={status})")
            status, _, body = _http_req(ctfd_opener, f"{shell_base}/shell/term/", timeout=20)
            if status != 200 or not body:
                raise RuntimeError(f"/shell/term/ failed (status={status})")
            status, _, raw_tok = _http_req(ctfd_opener, f"{shell_base}/shell/term/token", timeout=10)
            if status != 200:
                raise RuntimeError(f"/shell/term/token failed (status={status})")
            try:
                token_box[0] = json.loads(raw_tok.decode("utf-8", errors="replace")).get("token", "")
            except Exception:
                token_box[0] = ""

        if timed_call(recorder, "shell_spawn", open_shell):
            ws_box = [None]

            def connect_ws():
                ws_box[0] = open_ttyd_ws(args.host, 7681, ctfd_jar, token_box[0])

            timed_call(recorder, "shell_ws", connect_ws)
            return ctfd_opener, ws_box[0]
    return None


def realistic_user_stop(ctfd_opener, args, recorder):
    shell_base = f"http://{args.host}:7681"
    timed_call(
        recorder,
        "shell_stop",
        lambda: _http_req(
            ctfd_opener,
            f"{shell_base}/shell/stop",
            method="POST",
            data=b"",
            headers={"Origin": shell_base},
            timeout=15,
        ),
    )


def _drain_sockets(sockets):
    for s in sockets:
        if s is None:
            continue
        while True:
            try:
                if not s.recv(4096):
                    break
            except (BlockingIOError, OSError):
                break


def run_realistic_simulation(args, recorder, prefix):
    print(
        f"[Phase 1 & 2] {args.users} users registering on CTFd, solving challenges, "
        "submitting flags, and opening live terminal commands...",
        flush=True,
    )
    sessions = []
    with ThreadPoolExecutor(max_workers=args.users) as pool:
        futs = [pool.submit(realistic_user_up, i, prefix, args, recorder) for i in range(args.users)]
        for fut in as_completed(futs):
            res = fut.result()
            if res is not None:
                sessions.append(res)

    sockets = [ws for _, ws in sessions if ws is not None]
    print(
        f"[Phase 3] Holding {len(sessions)} shells ({len(sockets)} active WebSockets running "
        f"nmap/exiftool/PIL) for {args.hold_seconds}s (watch http://127.0.0.1:9090)...",
        flush=True,
    )

    deadline = time.monotonic() + args.hold_seconds
    sample_at = time.monotonic() + min(3.0, args.hold_seconds * 0.4)
    docker_stats = None
    while time.monotonic() < deadline:
        _drain_sockets(sockets)
        if docker_stats is None and time.monotonic() >= sample_at:
            docker_stats = sample_docker_stats()
        time.sleep(0.25)
    if docker_stats is None:
        docker_stats = sample_docker_stats()

    for s in sockets:
        try:
            s.close()
        except OSError:
            pass

    if sessions:
        print(f"[Phase 3] Stopping {len(sessions)} student shells concurrently...", flush=True)
        with ThreadPoolExecutor(max_workers=len(sessions)) as pool:
            futs = [pool.submit(realistic_user_stop, op, args, recorder) for op, _ in sessions]
            for fut in as_completed(futs):
                fut.result()
    return docker_stats


def simulate_user(user_idx, args, recorder, user_cred=None):
    web_base = f"http://{args.host}:5000"
    ctfd_base = f"http://{args.host}:8000"
    shell_base = f"http://{args.host}:7681"

    web_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    ctfd_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    if user_cred:
        ok = timed_call(
            recorder,
            "ctfd",
            lambda: login_ctfd_user(ctfd_opener, ctfd_base, user_cred["name"], user_cred["password"]),
        )
        if ok and args.with_shells:
            def spawn_and_stop():
                status, _, body = _http_req(ctfd_opener, f"{shell_base}/shell/term/", timeout=20)
                if status != 200 or not body:
                    raise RuntimeError(f"shell spawn failed status={status}")
                _http_req(
                    ctfd_opener,
                    f"{shell_base}/shell/stop",
                    method="POST",
                    data=b"",
                    headers={"Origin": shell_base},
                    timeout=15,
                )

            timed_call(recorder, "shell_spawn", spawn_and_stop)

    for _ in range(args.rounds):
        run_webapp_round(recorder, web_base, web_opener)
        run_recon_round(recorder, args.host)

        if user_cred:
            timed_call(recorder, "ctfd", lambda: _http_req(ctfd_opener, f"{ctfd_base}/challenges", timeout=10))
            timed_call(recorder, "ctfd", lambda: _http_req(ctfd_opener, f"{ctfd_base}/api/v1/challenges", timeout=10))
        else:
            timed_call(recorder, "ctfd", lambda: _http_req(ctfd_opener, f"{ctfd_base}/", timeout=10))
            timed_call(recorder, "ctfd", lambda: _http_req(ctfd_opener, f"{ctfd_base}/login", timeout=10))

        timed_call(recorder, "shell_launcher", lambda: _http_req(ctfd_opener, f"{shell_base}/healthz", timeout=10))
        timed_call(recorder, "shell_launcher", lambda: _http_req(ctfd_opener, f"{shell_base}/shell/", timeout=10))


def detect_issues(
    snapshot, mem_before, mem_min, mem_after, with_shells, users, realistic=False, cpu_peak_pct=None
):
    """Return a list of human-readable bottleneck/failure strings from collected metrics."""
    issues = []
    for comp, stats in sorted(snapshot.items()):
        if stats["err"] > 0:
            top = "; ".join(f"{cnt}x {msg}" for msg, cnt in stats["errors"])
            issues.append(f"{comp}: {stats['err']}/{stats['total']} failed ({top})")
        limit = P95_THRESHOLDS_MS.get(comp, 1000.0)
        if stats["p95"] > limit:
            issues.append(f"{comp}: high p95 latency {stats['p95']}ms (> {limit:.0f}ms threshold)")

    low_mem = min([m for m in (mem_min, mem_after) if m is not None], default=None)
    if low_mem is not None and low_mem < 1024.0:
        issues.append(f"Host MemAvailable dropped to {low_mem:.1f} MiB (< 1024 MiB)")

    if cpu_peak_pct is not None and cpu_peak_pct >= 95.0:
        issues.append(f"Host peak CPU reached {cpu_peak_pct:.1f}% (>= 95% threshold)")

    if (with_shells or realistic) and users >= 45:
        issues.append(
            f"Capacity note: {users} simultaneous shells approaches shell-spawner MAX_CONTAINERS=50 "
            "and uses substantial host RAM across containers"
        )
    return issues


def print_report(snapshot, elapsed_s, mem_before, mem_min, mem_after, docker_stats, issues, cpu_peak_pct=None):
    print(f"\n=== Load Test Summary ({elapsed_s:.1f}s) ===")
    print(f"{'Component':<16} {'Total':>7} {'OK':>7} {'Err':>6} {'p50 ms':>9} {'p95 ms':>9} {'Max ms':>9}")
    print("-" * 69)
    for comp, s in sorted(snapshot.items()):
        print(
            f"{comp:<16} {s['total']:>7} {s['ok']:>7} {s['err']:>6} "
            f"{s['p50']:>9.1f} {s['p95']:>9.1f} {s['max']:>9.1f}"
        )

    if mem_before is not None:
        peak_drop = round(mem_before - mem_min, 1) if mem_min is not None else 0.0
        print(
            f"\nHost MemAvailable: before={mem_before:.1f} MiB, "
            f"lowest={mem_min:.1f} MiB (peak drop={peak_drop:.1f} MiB), after={mem_after:.1f} MiB"
        )
    if cpu_peak_pct is not None:
        print(f"Host Peak CPU:     {cpu_peak_pct:.1f}%")
    if docker_stats:
        sh_cnt, tot_cpu, tot_mem = summarize_docker_stats(docker_stats)
        print(
            f"Peak Container Totals: active_shells={sh_cnt}, "
            f"summed_cpu={tot_cpu:.1f}%, summed_ram={tot_mem:.1f} MiB"
        )
        print("\nDocker stats snapshot:\n" + docker_stats)

    print("\n=== Issues detected ===")
    if not issues:
        print("None - all components stayed within error and latency thresholds.")
    else:
        for item in issues:
            print(f"- {item}")


def validate_args(args, parser):
    if args.host not in LOCAL_HOSTS and not args.allow_remote:
        parser.error(f"Refusing non-local host '{args.host}' without --allow-remote.")
    if args.with_shells and not args.with_ctfd_users:
        parser.error("--with-shells requires --with-ctfd-users.")
    if args.users < 1 or args.rounds < 1 or args.hold_seconds < 0:
        parser.error("--users and --rounds must be >= 1 and --hold-seconds >= 0.")


def main():
    parser = argparse.ArgumentParser(description="Simulate concurrent workshop load for TinkerHub CTF.")
    parser.add_argument("--users", type=int, default=45, help="Concurrent simulated users (default: 45)")
    parser.add_argument("--rounds", type=int, default=3, help="Workload rounds per user (default: 3)")
    parser.add_argument("--host", default="localhost", help="Target host (default: localhost)")
    parser.add_argument("--allow-remote", action="store_true", help="Allow targeting a non-local host")
    parser.add_argument("--with-ctfd-users", action="store_true", help="Create & auth temporary CTFd accounts")
    parser.add_argument("--with-shells", action="store_true", help="Also spawn & stop workspace containers")
    parser.add_argument(
        "--realistic",
        action="store_true",
        help="Full student lifecycle: self-register, browse, solve, submit flags, and hold live shells",
    )
    parser.add_argument(
        "--hold-seconds",
        type=int,
        default=12,
        help="Seconds to hold all spawned shells concurrently in --realistic mode (default: 12)",
    )
    parser.add_argument(
        "--keep-users",
        action="store_true",
        help="Do not prompt for admin cleanup in --realistic mode (leaves stress_* accounts on scoreboard)",
    )
    args = parser.parse_args()
    validate_args(args, parser)

    admin = None
    temp_users = [None] * args.users
    stress_prefix = f"stress_{secrets.token_hex(2)}"

    if args.realistic and not args.keep_users:
        admin_user = input("CTFd admin username for post-test cleanup [admin] (or --keep-users): ").strip() or "admin"
        admin_pw = getpass.getpass("CTFd admin password (leave blank to skip cleanup & keep stress_* users): ")
        if admin_pw:
            admin = CTFdAdmin(f"http://{args.host}:8000", admin_pw, admin_user=admin_user)
    elif args.with_ctfd_users:
        admin_user = input("CTFd admin username [admin]: ").strip() or "admin"
        admin_pw = getpass.getpass("CTFd admin password (to create/clean temp loadtest users): ")
        admin = CTFdAdmin(f"http://{args.host}:8000", admin_pw, admin_user=admin_user)
        print(f"Creating {args.users} temporary CTFd users...")
        temp_users = admin.create_temp_users(args.users)

    recorder = MetricsRecorder()
    mem_before = read_mem_available_mb()
    mem_min = mem_before
    cpu_peak_pct = None
    stop_mem = threading.Event()

    def resource_sampler():
        nonlocal mem_min, cpu_peak_pct
        prev_cpu = read_cpu_jiffies()
        while not stop_mem.is_set():
            cur = read_mem_available_mb()
            if cur is not None and (mem_min is None or cur < mem_min):
                mem_min = cur
            cur_cpu = read_cpu_jiffies()
            if prev_cpu is not None and cur_cpu is not None:
                dt = cur_cpu[0] - prev_cpu[0]
                di = cur_cpu[1] - prev_cpu[1]
                if dt > 0:
                    pct = round(100.0 * (1.0 - di / dt), 1)
                    if cpu_peak_pct is None or pct > cpu_peak_pct:
                        cpu_peak_pct = pct
            prev_cpu = cur_cpu
            stop_mem.wait(0.5)

    sampler = threading.Thread(target=resource_sampler, daemon=True)
    sampler.start()

    print(
        f"Running {args.users} concurrent users x {args.rounds} rounds against {args.host} "
        f"(realistic={args.realistic}, ctfd_users={args.with_ctfd_users}, shells={args.with_shells})..."
    )
    t0 = time.perf_counter()
    docker_stats = None
    try:
        if args.realistic:
            docker_stats = run_realistic_simulation(args, recorder, stress_prefix)
        else:
            with ThreadPoolExecutor(max_workers=args.users) as pool:
                futures = [
                    pool.submit(simulate_user, i, args, recorder, temp_users[i])
                    for i in range(args.users)
                ]
                for fut in as_completed(futures):
                    fut.result()
            docker_stats = sample_docker_stats()
    finally:
        stop_mem.set()
        sampler.join(timeout=2)
        if admin is not None and args.realistic:
            removed = admin.delete_users_by_prefix(stress_prefix)
            print(f"[Phase 4] Cleaned up {removed} temporary '{stress_prefix}_*' CTFd users.")
        elif admin is not None and temp_users and temp_users[0] is not None:
            print(f"Cleaning up {len(temp_users)} temporary CTFd users...")
            admin.delete_temp_users(temp_users)

    elapsed_s = time.perf_counter() - t0
    mem_after = read_mem_available_mb()
    snapshot = recorder.snapshot()
    issues = detect_issues(
        snapshot,
        mem_before,
        mem_min,
        mem_after,
        args.with_shells,
        args.users,
        realistic=args.realistic,
        cpu_peak_pct=cpu_peak_pct,
    )
    print_report(
        snapshot,
        elapsed_s,
        mem_before,
        mem_min,
        mem_after,
        docker_stats,
        issues,
        cpu_peak_pct=cpu_peak_pct,
    )

    total_errors = sum(s["err"] for s in snapshot.values())
    sys.exit(1 if total_errors > 0 else 0)


if __name__ == "__main__":
    main()
