"""
Internal-only container spawner with a fixed, hardcoded security policy.

Accepts only user IDs over an internal Docker network and enforces the
exact workspace image, read-only rootfs, dropped capabilities, and resource
limits regardless of caller input.
"""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
import threading
import time

import docker

WORKSPACE_IMAGE = os.environ.get("WORKSPACE_IMAGE", "ctf-student-shell:latest")
LAB_NETWORK = os.environ.get("LAB_NETWORK", "ctf-lab-net")
MAX_CONTAINERS = int(os.environ.get("MAX_CONTAINERS", "50"))
PORT = int(os.environ.get("PORT", "7682"))
SPAWNER_SECRET = os.environ.get("SPAWNER_SECRET", "")
# A freshly created shell is exempt from sweep() for this long. The launcher only learns about a
# new container after ttyd is accepting connections, so an in-flight sweep must not race it.
SWEEP_GRACE_SEC = float(os.environ.get("SWEEP_GRACE_SEC", "30"))


class CapacityError(Exception):
    """Raised when active student shell containers reach MAX_CONTAINERS."""


def _slug(name: str | None, fallback: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", (name or "").lower()).strip("-")[:24].strip("-")
    return slug or fallback


class ContainerSpawner:
    """Manages locked-down student shell containers behind a narrow policy."""

    def __init__(
        self,
        docker_client,
        *,
        workspace_image=WORKSPACE_IMAGE,
        lab_network=LAB_NETWORK,
        max_containers=MAX_CONTAINERS,
        sweep_grace_sec=SWEEP_GRACE_SEC,
        clock=time.monotonic,
    ):
        self.docker = docker_client
        self.workspace_image = workspace_image
        self.lab_network = lab_network
        self.max_containers = max_containers
        self.sweep_grace_sec = sweep_grace_sec
        self.clock = clock
        self._born: dict[str, float] = {}  # container name -> creation time (this process only)
        self._locks: dict[int, threading.Lock] = {}
        self._locks_guard = threading.Lock()
        self._spawn_guard = threading.Lock()

    def _lock_for(self, user_id: int) -> threading.Lock:
        with self._locks_guard:
            lock = self._locks.get(user_id)
            if lock is None:
                lock = threading.Lock()
                self._locks[user_id] = lock
            return lock

    def _remove(self, container):
        container.remove(force=True)
        self._born.pop(container.name, None)

    def _find_user_containers(self, user_id: int):
        return self.docker.containers.list(
            all=True,
            filters={"label": ["ctf.role=student-shell", f"ctf.user_id={user_id}"]},
        )

    def ensure(self, user_id: int, expected_name: str | None = None, username: str | None = None) -> dict:
        with self._lock_for(user_id):
            existing = self._find_user_containers(user_id)
            if expected_name:
                for container in existing:
                    if (
                        container.name == expected_name
                        and getattr(container, "status", "") == "running"
                    ):
                        return {"name": expected_name, "created": False}

            for container in existing:
                self._remove(container)

            slug = _slug(username, f"player-{user_id}")
            name = f"ctf-shell-{slug}-{user_id}-{secrets.token_hex(3)}"
            token = secrets.token_hex(16)
            auth_header = "Basic " + base64.b64encode(f"player:{token}".encode()).decode()

            with self._spawn_guard:
                active = self.docker.containers.list(filters={"label": "ctf.role=student-shell"})
                if len(active) >= self.max_containers:
                    raise CapacityError("All terminal slots are currently in use.")

                self.docker.containers.run(
                    image=self.workspace_image,
                    name=name,
                    hostname="ctf",
                    command=["ttyd", "-p", "7681", "-W", "-q", "-c", f"player:{token}", "bash", "-l"],
                    detach=True,
                    user="player",
                    environment={"CTF_USER": slug, "USER": slug, "LOGNAME": slug},
                    cap_drop=["ALL"],
                    security_opt=["no-new-privileges:true"],
                    read_only=True,
                    tmpfs={
                        "/home/player": "rw,nosuid,nodev,size=32m,uid=1000,gid=1000",
                        "/tmp": "rw,noexec,nosuid,nodev,size=16m",
                    },
                    mem_limit="256m",
                    nano_cpus=500_000_000,
                    pids_limit=64,
                    network=self.lab_network,
                    labels={"ctf.role": "student-shell", "ctf.user_id": str(user_id)},
                )
                self._born[name] = self.clock()
            return {"name": name, "auth_header": auth_header, "created": True}

    def stop(self, user_id: int):
        with self._lock_for(user_id):
            for container in self._find_user_containers(user_id):
                self._remove(container)

    def sweep(self, keep_names: set[str]):
        containers = self.docker.containers.list(
            all=True, filters={"label": "ctf.role=student-shell"}
        )
        live = {c.name for c in containers}
        for gone in [n for n in self._born if n not in live]:
            del self._born[gone]
        now = self.clock()
        for container in containers:
            if container.name in keep_names:
                continue
            born = self._born.get(container.name)
            if born is not None and (now - born) < self.sweep_grace_sec:
                continue
            uid_raw = (getattr(container, "labels", None) or {}).get("ctf.user_id", "")
            if uid_raw.isdigit() and self._lock_for(int(uid_raw)).locked():
                continue
            self._remove(container)


def make_handler(spawner: ContainerSpawner, spawner_secret: str = SPAWNER_SECRET):
    class SpawnerHandler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.request.settimeout(10)

        def _authorized(self) -> bool:
            if not spawner_secret:
                return True
            auth = self.headers.get("Authorization", "")
            expected = f"Bearer {spawner_secret}"
            if not secrets.compare_digest(auth, expected):
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def _send_json(self, status: int, payload: dict):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict:
            try:
                length = int(self.headers.get("Content-Length", "0") or 0)
            except ValueError as exc:
                raise ValueError("invalid content-length") from exc
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 65536))
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def do_GET(self):
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok"})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self):
            if not self._authorized():
                return
            if self.path == "/sweep":
                try:
                    data = self._read_json()
                except Exception:
                    return self._send_json(400, {"error": "invalid json"})
                keep = {str(x) for x in data.get("keep", [])}
                spawner.sweep(keep)
                return self._send_json(200, {"ok": True})

            m = re.fullmatch(r"/containers/(\d+)", self.path)
            if not m:
                return self._send_json(404, {"error": "not found"})
            try:
                data = self._read_json()
            except Exception:
                return self._send_json(400, {"error": "invalid json"})
            uid = int(m.group(1))
            expected = data.get("expected_name")
            username = data.get("username")
            try:
                result = spawner.ensure(
                    uid,
                    str(expected) if expected else None,
                    username=str(username) if username else None,
                )
            except CapacityError as e:
                return self._send_json(503, {"error": str(e)})
            return self._send_json(201 if result["created"] else 200, result)

        def do_DELETE(self):
            if not self._authorized():
                return
            m = re.fullmatch(r"/containers/(\d+)", self.path)
            if not m:
                return self._send_json(404, {"error": "not found"})
            spawner.stop(int(m.group(1)))
            return self._send_json(200, {"ok": True})

        def log_message(self, format, *args):
            return

    return SpawnerHandler


if __name__ == "__main__":
    spawner = ContainerSpawner(docker.from_env())
    server = ThreadingHTTPServer(("0.0.0.0", PORT), make_handler(spawner))
    print(f"shell-spawner listening on :{PORT}", flush=True)
    server.serve_forever()
