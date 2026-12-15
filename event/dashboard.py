#!/usr/bin/env python3
"""
Local-only Organizer Ops Dashboard for TinkerHub CTF.

Binds strictly to 127.0.0.1 (never exposed to LAN participants), uses zero
external dependencies or CDNs, and provides live service health, Docker
container/shell stats, and background self-test / load-test execution.

Usage:
    python3 dashboard.py [--port 9090]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CSRF_TOKEN = secrets.token_hex(16)
MAX_SHELLS = 50
SHELL_NAME_RE = re.compile(r"ctf-shell-[a-z0-9-]+")

HTTP_TARGETS = (
    ("webapp", "http://127.0.0.1:5000/"),
    ("ctfd", "http://127.0.0.1:8000/"),
    ("shell-launcher", "http://127.0.0.1:7681/healthz"),
)
RECON_PORTS = (2100, 2121, 4444, 5151, 7331, 8080, 9200)

_job_lock = threading.Lock()
_job = {
    "kind": None,
    "running": False,
    "exit_code": None,
    "started_at": None,
    "finished_at": None,
    "output": "",
}


def read_host_stats():
    mem_total = None
    mem_avail = None
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_total = round(int(line.split()[1]) / 1024.0, 1)
                elif line.startswith("MemAvailable:"):
                    mem_avail = round(int(line.split()[1]) / 1024.0, 1)
    except OSError:
        pass

    try:
        load1, load5, load15 = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        load1 = load5 = load15 = None

    bridge = "missing"
    try:
        res = subprocess.run(
            ["ip", "link", "show", "br-ctf-lab"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res.returncode == 0:
            bridge = "UP" if "state UP" in res.stdout or ",UP" in res.stdout else "present"
    except Exception:
        bridge = "unknown"

    return {
        "mem_total_mb": mem_total,
        "mem_avail_mb": mem_avail,
        "load": [load1, load5, load15],
        "bridge": bridge,
    }


def _probe_http(name, url):
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(url, timeout=1.5) as r:
            r.read(64)
            return {
                "name": name,
                "ok": 200 <= r.status < 400,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "detail": f"HTTP {r.status}",
            }
    except Exception as e:
        return {
            "name": name,
            "ok": False,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "detail": str(e)[:80],
        }


def _probe_tcp(port):
    t0 = time.perf_counter()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.5) as s:
            s.settimeout(1.5)
            if port == 8080:
                s.sendall(b"GET / HTTP/1.1\r\nHost: probe\r\n\r\n")
            elif port == 5151:
                s.sendall(b"probe!")  # the door controller answers a bad header with an error frame
            data = s.recv(1)
            ok = len(data) > 0
            detail = "responding" if ok else "EOF (empty)"
    except Exception as e:
        ok = False
        detail = str(e)[:80]
    return {
        "name": f"recon:{port}",
        "ok": ok,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "detail": detail,
    }


def probe_services():
    with ThreadPoolExecutor(max_workers=9) as pool:
        futs = [pool.submit(_probe_http, name, url) for name, url in HTTP_TARGETS]
        futs += [pool.submit(_probe_tcp, port) for port in RECON_PORTS]
        return [f.result() for f in futs]


def collect_docker():
    containers = []
    shells = []
    try:
        ps_res = subprocess.run(
            ["docker", "ps", "--format", '{{.Names}}\t{{.Status}}\t{{.Label "ctf.role"}}'],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if ps_res.returncode != 0:
            err = (ps_res.stderr or ps_res.stdout or "docker ps failed").strip()
            return [], [], err.splitlines()[-1][:140]

        stats_map = {}
        st_res = subprocess.run(
            [
                "docker",
                "stats",
                "--no-stream",
                "--format",
                "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.PIDs}}",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if st_res.returncode == 0:
            for line in st_res.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) == 5:
                    stats_map[parts[0]] = {
                        "cpu": parts[1],
                        "mem": parts[2],
                        "mem_pct": parts[3],
                        "pids": parts[4],
                    }

        for line in ps_res.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            name = parts[0].strip()
            status = parts[1].strip()
            role = parts[2].strip() if len(parts) > 2 else ""
            st = stats_map.get(name, {})
            entry = {
                "name": name,
                "status": status,
                "cpu": st.get("cpu", "-"),
                "mem": st.get("mem", "-"),
                "mem_pct": st.get("mem_pct", "-"),
                "pids": st.get("pids", "-"),
            }
            if role == "student-shell":
                shells.append(entry)
            else:
                containers.append(entry)

        containers.sort(key=lambda c: c["name"])
        shells.sort(key=lambda c: c["name"])
        return containers, shells, None
    except Exception as e:
        return [], [], str(e)[:140]


def get_job_snapshot():
    with _job_lock:
        return dict(_job)


def start_background_job(kind, cmd):
    with _job_lock:
        if _job["running"]:
            return False, f"Job '{_job['kind']}' is already running."
        _job.update(
            {
                "kind": kind,
                "running": True,
                "exit_code": None,
                "started_at": time.strftime("%H:%M:%S"),
                "finished_at": None,
                "output": f"$ {' '.join(cmd)}\n",
            }
        )

    def runner():
        rc = -1
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=BASE_DIR,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                with _job_lock:
                    _job["output"] = (_job["output"] + line)[-24000:]
            rc = proc.wait()
        except Exception as e:
            with _job_lock:
                _job["output"] += f"\nError: {e}\n"
        finally:
            with _job_lock:
                _job["running"] = False
                _job["exit_code"] = rc
                _job["finished_at"] = time.strftime("%H:%M:%S")

    threading.Thread(target=runner, daemon=True).start()
    return True, "started"


def stop_student_shell(name):
    if not SHELL_NAME_RE.fullmatch(name):
        return 400, {"error": "Invalid student shell container name."}
    chk = subprocess.run(
        ["docker", "ps", "-q", "--filter", "label=ctf.role=student-shell", "--filter", f"name=^/{name}$"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    if chk.returncode != 0:
        return 500, {"error": (chk.stderr or "docker ps failed").strip()[:140]}
    if not chk.stdout.strip():
        return 404, {"error": f"Active student shell '{name}' not found."}
    rm = subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=10)
    if rm.returncode != 0:
        return 500, {"error": (rm.stderr or "docker rm failed").strip()[:140]}
    return 200, {"ok": True, "stopped": name}


HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TinkerHub CTF — Ops Dashboard</title>
<style>
  :root {
    --bg: #0f1218; --card: #171c26; --border: #273042; --text: #e6ecf5;
    --muted: #8b9bb4; --ok: #22c55e; --bad: #ef4444; --warn: #f59e0b; --accent: #3b82f6;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
  header { display: flex; align-items: center; gap: 14px; padding: 14px 24px; background: var(--card); border-bottom: 1px solid var(--border); }
  header h1 { font-size: 18px; margin: 0; }
  .badge { font-size: 12px; padding: 3px 8px; border-radius: 999px; background: #1f2937; color: var(--muted); border: 1px solid var(--border); }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: var(--ok); margin-right: 6px; }
  .grow { margin-left: auto; display: flex; gap: 10px; align-items: center; }
  main { max-width: 1200px; margin: 20px auto; padding: 0 20px 40px; display: grid; gap: 18px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi-val { font-size: 26px; font-weight: 700; margin-top: 6px; }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  h2 { font-size: 15px; margin: 0 0 12px; display: flex; align-items: center; justify-content: space-between; }
  .svc-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 10px; }
  .svc { background: #12161f; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
  .svc-top { display: flex; justify-content: space-between; align-items: center; font-weight: 600; font-size: 13px; }
  .pill { font-size: 11px; padding: 2px 7px; border-radius: 999px; font-weight: 600; }
  .pill.ok { background: rgba(34,197,94,0.16); color: var(--ok); }
  .pill.bad { background: rgba(239,68,68,0.16); color: var(--bad); }
  .svc-sub { font-size: 12px; color: var(--muted); margin-top: 5px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 12px; }
  button { background: var(--accent); color: #fff; border: 0; padding: 7px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 600; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  button.sec { background: #263144; }
  button.danger { background: #b91c1c; padding: 4px 10px; font-size: 12px; }
  input[type=number] { width: 72px; padding: 6px 8px; background: #10141c; color: var(--text); border: 1px solid var(--border); border-radius: 6px; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 12px; font-size: 13px; }
  pre { background: #0a0d12; border: 1px solid var(--border); border-radius: 8px; padding: 12px; max-height: 320px; overflow: auto; font-size: 12px; line-height: 1.45; margin: 0; white-space: pre-wrap; }
  .warn-box { background: rgba(245,158,11,0.12); border: 1px solid rgba(245,158,11,0.4); color: #fcd34d; padding: 10px 12px; border-radius: 8px; font-size: 13px; }
</style>
</head>
<body>
<header>
  <h1>TinkerHub CTF — Ops Dashboard</h1>
  <span class="badge">127.0.0.1 local-only</span>
  <div class="grow">
    <span class="badge"><span class="dot"></span><span id="updated">connecting...</span></span>
    <button class="sec" onclick="refreshNow()">Refresh</button>
  </div>
</header>
<main>
  <div class="kpis">
    <div class="card"><div class="kpi-label">Services Healthy</div><div class="kpi-val" id="k-svc">-</div><div class="kpi-sub">webapp + ctfd + shell + 6 recon</div></div>
    <div class="card"><div class="kpi-label">Active Student Shells</div><div class="kpi-val" id="k-shells">-</div><div class="kpi-sub">max 50 concurrent workspaces</div></div>
    <div class="card"><div class="kpi-label">Host Available RAM</div><div class="kpi-val" id="k-mem">-</div><div class="kpi-sub" id="k-load">load: -</div></div>
    <div class="card"><div class="kpi-label">Lab Isolation Bridge</div><div class="kpi-val" id="k-bridge">-</div><div class="kpi-sub">br-ctf-lab (10.10.10.0/24)</div></div>
  </div>

  <div class="card">
    <h2>Service Health</h2>
    <div class="svc-grid" id="svc-grid"></div>
  </div>

  <div class="card">
    <h2>Containers <span class="badge" id="c-count">0</span></h2>
    <div id="docker-err"></div>
    <table>
      <thead><tr><th>Name</th><th>Status</th><th>CPU</th><th>Memory</th><th>PIDs</th></tr></thead>
      <tbody id="c-body"></tbody>
    </table>
  </div>

  <div class="card">
    <h2>Active Student Shells <span class="badge" id="s-count">0 / 50</span></h2>
    <table>
      <thead><tr><th>Container</th><th>Status</th><th>CPU</th><th>Memory</th><th>PIDs</th><th>Action</th></tr></thead>
      <tbody id="s-body"></tbody>
    </table>
  </div>

  <div class="card">
    <h2>Diagnostics &amp; Load Test <span class="badge" id="job-badge">idle</span></h2>
    <div class="controls">
      <label>Users: <input type="number" id="lt-users" value="45" min="1" max="100"></label>
      <label>Rounds: <input type="number" id="lt-rounds" value="3" min="1" max="10"></label>
      <button id="btn-lt" onclick="runLoadTest()">Run Load Test</button>
      <button id="btn-st" class="sec" onclick="runSelfTest()">Run Self-Test</button>
    </div>
    <pre id="job-out">No diagnostic job run yet.</pre>
  </div>
</main>
<script>
const CSRF = "__CSRF_TOKEN__";
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
async function postJson(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": CSRF},
    body: JSON.stringify(body || {})
  });
  return {status: res.status, data: await res.json()};
}
async function killShell(name) {
  const {status, data} = await postJson(`/api/shells/${encodeURIComponent(name)}/stop`, {});
  if (status >= 400) alert(data.error || "Failed to stop shell");
  refreshNow();
}
async function runLoadTest() {
  const users = Number(document.getElementById("lt-users").value) || 45;
  const rounds = Number(document.getElementById("lt-rounds").value) || 3;
  const {status, data} = await postJson("/api/loadtest", {users, rounds});
  if (status >= 400) alert(data.error || "Could not start load test");
  refreshNow();
}
async function runSelfTest() {
  const {status, data} = await postJson("/api/selftest", {});
  if (status >= 400) alert(data.error || "Could not start self-test");
  refreshNow();
}
function render(d) {
  const up = d.services.filter(s => s.ok).length;
  document.getElementById("k-svc").textContent = `${up} / ${d.services.length}`;
  document.getElementById("k-shells").textContent = `${d.shells.length} / ${d.max_shells}`;
  if (d.host.mem_avail_mb !== null && d.host.mem_total_mb !== null) {
    document.getElementById("k-mem").textContent = `${(d.host.mem_avail_mb/1024).toFixed(1)} / ${(d.host.mem_total_mb/1024).toFixed(1)} GiB`;
  }
  document.getElementById("k-load").textContent = `load: ${(d.host.load || []).join(" / ")}`;
  document.getElementById("k-bridge").textContent = d.host.bridge;
  document.getElementById("updated").textContent = `updated ${new Date().toLocaleTimeString()}`;

  document.getElementById("svc-grid").innerHTML = d.services.map(s => `
    <div class="svc">
      <div class="svc-top">
        <span>${esc(s.name)}</span>
        <span class="pill ${s.ok ? "ok" : "bad"}">${s.ok ? "UP" : "DOWN"}</span>
      </div>
      <div class="svc-sub">${esc(s.latency_ms)} ms &middot; ${esc(s.detail)}</div>
    </div>`).join("");

  document.getElementById("docker-err").innerHTML = d.docker_error
    ? `<div class="warn-box">${esc(d.docker_error)}</div>` : "";
  document.getElementById("c-count").textContent = d.containers.length;
  document.getElementById("c-body").innerHTML = d.containers.length
    ? d.containers.map(c => `<tr><td><code>${esc(c.name)}</code></td><td>${esc(c.status)}</td><td>${esc(c.cpu)}</td><td>${esc(c.mem)}</td><td>${esc(c.pids)}</td></tr>`).join("")
    : `<tr><td colspan="5" style="color:var(--muted)">No containers reported.</td></tr>`;

  document.getElementById("s-count").textContent = `${d.shells.length} / ${d.max_shells}`;
  document.getElementById("s-body").innerHTML = d.shells.length
    ? d.shells.map(s => `<tr><td><code>${esc(s.name)}</code></td><td>${esc(s.status)}</td><td>${esc(s.cpu)}</td><td>${esc(s.mem)}</td><td>${esc(s.pids)}</td><td><button class="danger" onclick="killShell('${esc(s.name)}')">Kill</button></td></tr>`).join("")
    : `<tr><td colspan="6" style="color:var(--muted)">No active student shells.</td></tr>`;

  const j = d.job || {};
  document.getElementById("btn-lt").disabled = !!j.running;
  document.getElementById("btn-st").disabled = !!j.running;
  document.getElementById("job-badge").textContent = j.running
    ? `running (${j.kind} since ${j.started_at})`
    : (j.kind ? `${j.kind}: exit ${j.exit_code} at ${j.finished_at}` : "idle");
  if (j.output) {
    const pre = document.getElementById("job-out");
    pre.textContent = j.output;
    pre.scrollTop = pre.scrollHeight;
  }
}
async function refreshNow() {
  try {
    const res = await fetch("/api/status");
    render(await res.json());
  } catch (e) {
    document.getElementById("updated").textContent = "disconnected";
  }
}
refreshNow();
setInterval(refreshNow, 3000);
</script>
</body>
</html>
""".replace("__CSRF_TOKEN__", CSRF_TOKEN)


class DashboardHandler(BaseHTTPRequestHandler):
    def _send(self, status, content_type, body_bytes):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body_bytes)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body_bytes)

    def _send_json(self, status, payload):
        self._send(status, "application/json", json.dumps(payload).encode("utf-8"))

    def _allowed_hosts(self):
        port = self.server.server_port
        return {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _check_local_host(self):
        host = self.headers.get("Host", "").strip().lower()
        if host not in self._allowed_hosts():
            self._send_json(403, {"error": "Invalid Host header."})
            return False
        return True

    def _check_csrf(self):
        token = self.headers.get("X-CSRF-Token", "")
        if not secrets.compare_digest(token, CSRF_TOKEN):
            self._send_json(403, {"error": "Invalid or missing CSRF token."})
            return False
        return True

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            return {}
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 16384))
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def do_GET(self):
        if not self._check_local_host():
            return
        if self.path == "/":
            self._send(200, "text/html; charset=utf-8", HTML_PAGE.encode("utf-8"))
        elif self.path == "/api/status":
            with ThreadPoolExecutor(max_workers=3) as pool:
                f_host = pool.submit(read_host_stats)
                f_svc = pool.submit(probe_services)
                f_doc = pool.submit(collect_docker)
                host = f_host.result()
                services = f_svc.result()
                containers, shells, docker_err = f_doc.result()
            self._send_json(
                200,
                {
                    "host": host,
                    "services": services,
                    "containers": containers,
                    "shells": shells,
                    "max_shells": MAX_SHELLS,
                    "docker_error": docker_err,
                    "job": get_job_snapshot(),
                },
            )
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        if not self._check_local_host():
            return
        origin = self.headers.get("Origin", "").strip()
        if origin:
            parsed = urllib.parse.urlsplit(origin)
            if parsed.scheme.lower() not in ("http", "https") or parsed.netloc.lower() not in self._allowed_hosts():
                return self._send_json(403, {"error": "Cross-origin request blocked."})
        if not self._check_csrf():
            return

        if self.path == "/api/loadtest":
            body = self._read_json()
            try:
                users = max(1, min(100, int(body.get("users", 45))))
                rounds = max(1, min(10, int(body.get("rounds", 3))))
            except (TypeError, ValueError):
                return self._send_json(400, {"error": "Invalid users/rounds value."})
            ok, msg = start_background_job(
                "loadtest",
                [sys.executable, "loadtest.py", "--users", str(users), "--rounds", str(rounds)],
            )
            return self._send_json(202 if ok else 409, {"ok": ok, "message": msg} if ok else {"error": msg})

        if self.path == "/api/selftest":
            ok, msg = start_background_job("selftest", [sys.executable, "selftest.py"])
            return self._send_json(202 if ok else 409, {"ok": ok, "message": msg} if ok else {"error": msg})

        m = re.fullmatch(r"/api/shells/([^/]+)/stop", self.path)
        if m:
            code, payload = stop_student_shell(urllib.parse.unquote(m.group(1)))
            return self._send_json(code, payload)

        self._send_json(404, {"error": "Not found"})

    def log_message(self, format, *args):
        return


def make_server(host="127.0.0.1", port=9090):
    if host != "127.0.0.1":
        raise ValueError("Ops dashboard must bind strictly to 127.0.0.1.")
    return ThreadingHTTPServer((host, port), DashboardHandler)


def main():
    parser = argparse.ArgumentParser(description="Local-only Organizer Ops Dashboard for TinkerHub CTF.")
    parser.add_argument("--port", type=int, default=9090, help="Local port (default: 9090)")
    parser.add_argument("--open", action="store_true", help="Open the dashboard URL in the default browser")
    args = parser.parse_args()

    server = make_server("127.0.0.1", args.port)
    url = f"http://127.0.0.1:{args.port}"
    print(f"TinkerHub CTF Ops Dashboard running at {url} (local-only, Ctrl+C to stop)")
    if args.open and (sys.platform != "linux" or os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        threading.Timer(0.3, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
