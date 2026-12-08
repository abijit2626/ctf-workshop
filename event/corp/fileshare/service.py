"""
TinkerHub CTF - Operations Set 1 target: TinkerCorp corporate file share.

Simplified FTP-style text protocol, solvable with `nc` (same idea as the
anonymous FTP in recon/service.py: no passive-mode data channel, so it works
behind any Docker/Podman port mapping). Anonymous login is allowed and
serves every file in ./files. Most files are noise; a few matter.

Commands: USER anonymous, PASS <anything>, LIST, RETR <file>, HELP, QUIT.
Stdlib only, offline.
"""
import ipaddress
import os
import socketserver
import threading
import time

PORT = int(os.environ.get("FILESHARE_PORT", "10021"))
FILES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")
FLAG_FOUND_BUILDING = "flag{f0und_th3_bu1ld1ng}"

MAX_LINE_BYTES = 4096        # bounded reads: no giant lines
IDLE_TIMEOUT = 120           # seconds a client may sit idle
MAX_ACTIVE = 128             # concurrent connections
STUDENT_NET = ipaddress.ip_network("10.10.10.128/25")
MAX_ACTIVE_PER_STUDENT_IP = 16
MAX_ACTIVE_PER_NAT_IP = 96
MAX_SESSION_SEC = 90
MAX_COMMANDS = 64


def _ip_limit(ip: str) -> int:
    try:
        addr = ipaddress.ip_address(ip)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if addr in STUDENT_NET:
            return MAX_ACTIVE_PER_STUDENT_IP
    except ValueError:
        pass
    return MAX_ACTIVE_PER_NAT_IP


def _readline_deadline(sock, buf: bytearray, deadline: float, max_bytes: int = MAX_LINE_BYTES) -> bytes:
    while True:
        nl = buf.find(b"\n")
        if nl != -1 or len(buf) >= max_bytes:
            end = min(nl + 1, max_bytes) if nl != -1 else max_bytes
            line = bytes(buf[:end])
            del buf[:end]
            return line
        rem = max(0.0, min(float(IDLE_TIMEOUT), deadline - time.monotonic()))
        if rem <= 0:
            return b""
        sock.settimeout(rem)
        chunk = sock.recv(min(4096, max_bytes - len(buf)))
        if not chunk:
            line = bytes(buf)
            buf.clear()
            return line
        buf.extend(chunk)

BANNER = (
    "220 TinkerCorp Corporate File Share (tc-fs 2.1) ready.\r\n"
    "220-Anonymous access is enabled for the new-starter welcome kit.\r\n"
    f"220-Facilities asset tag: {FLAG_FOUND_BUILDING}\r\n"
    "220 Type HELP for commands.\r\n"
)
HELP = (
    "214-Commands: USER, PASS, LIST, RETR <file>, QUIT\r\n"
    "214 Example: USER anonymous / PASS guest / LIST / RETR <file>\r\n"
)


def load_files():
    files = {}
    for name in sorted(os.listdir(FILES_DIR)):
        path = os.path.join(FILES_DIR, name)
        if os.path.isfile(path):
            with open(path, "rb") as f:
                files[name] = f.read()
    return files


FILES = load_files()
_active = threading.BoundedSemaphore(MAX_ACTIVE)


class FileShareHandler(socketserver.StreamRequestHandler):
    def send(self, text):
        self.wfile.write(text.encode() if isinstance(text, str) else text)

    def handle(self):
        try:
            self.request.settimeout(IDLE_TIMEOUT)
            self.session()
        except OSError:
            pass

    def session(self):
        deadline = time.monotonic() + MAX_SESSION_SEC
        buf = bytearray()
        self.send(BANNER)
        user_ok = logged_in = False
        for _ in range(MAX_COMMANDS):
            line = _readline_deadline(self.request, buf, deadline)
            if not line:
                return
            cmd = line.decode(errors="replace").strip()
            verb, _, arg = cmd.partition(" ")
            verb, arg = verb.upper(), arg.strip()
            if verb == "USER":
                user_ok = arg.lower() in ("anonymous", "ftp")
                self.send("331 Anonymous login ok, send any password.\r\n" if user_ok
                          else "530 Only anonymous access is enabled.\r\n")
            elif verb == "PASS":
                if user_ok:
                    logged_in = True
                    self.send("230 Login successful. Welcome to TinkerCorp.\r\n")
                else:
                    self.send("503 Login with USER first.\r\n")
            elif verb == "HELP":
                self.send(HELP)
            elif verb == "QUIT":
                self.send("221 Goodbye.\r\n")
                return
            elif verb in ("LIST", "RETR") and not logged_in:
                self.send("530 Please login with USER and PASS.\r\n")
            elif verb == "LIST":
                self.send("150 Here comes the directory listing.\r\n")
                for name, data in FILES.items():
                    self.send(f"-rw-r--r-- 1 ftp ftp {len(data):>6} Nov 14 09:00 {name}\r\n")
                self.send("226 Directory send OK.\r\n")
            elif verb == "RETR":
                data = FILES.get(arg)  # exact name only: no paths, no traversal
                if data is None:
                    self.send("550 Failed to open file. Check the name with LIST.\r\n")
                    continue
                self.send(f"150 Opening data connection for {arg} ({len(data)} bytes).\r\n")
                self.send(data if data.endswith(b"\n") else data + b"\r\n")
                self.send("226 Transfer complete.\r\n")
            else:
                self.send("500 Unknown command. Type HELP.\r\n")


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, *args, **kwargs):
        self._slots = _active
        self._ip_lock = threading.Lock()
        self._ip_counts: dict[str, int] = {}
        super().__init__(*args, **kwargs)

    def _release_slot(self, ip: str):
        with self._ip_lock:
            cnt = self._ip_counts.get(ip, 0) - 1
            if cnt <= 0:
                self._ip_counts.pop(ip, None)
            else:
                self._ip_counts[ip] = cnt
        self._slots.release()

    def process_request(self, request, client_address):
        ip = client_address[0] if client_address else ""
        with self._ip_lock:
            if self._ip_counts.get(ip, 0) >= _ip_limit(ip):
                self.shutdown_request(request)
                return
            if not self._slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            self._ip_counts[ip] = self._ip_counts.get(ip, 0) + 1
        try:
            super().process_request(request, client_address)
        except Exception:
            self._release_slot(ip)
            raise

    def process_request_thread(self, request, client_address):
        ip = client_address[0] if client_address else ""
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release_slot(ip)


if __name__ == "__main__":
    with ThreadingTCPServer(("0.0.0.0", PORT), FileShareHandler) as server:
        print(f"File share serving {len(FILES)} files on port {PORT}", flush=True)
        server.serve_forever()
