"""
TinkerHub CTF - Operations Set 1 target: TinkerCorp corporate file share.

Simplified FTP-style text protocol, solvable with `nc` (same idea as the
anonymous FTP in recon/service.py: no passive-mode data channel, so it works
behind any Docker/Podman port mapping). Anonymous login is allowed and
serves every file in ./files. Most files are noise; a few matter.

Commands: USER anonymous, PASS <anything>, LIST, RETR <file>, HELP, QUIT.
Stdlib only, offline.
"""
import os
import socketserver
import threading

PORT = int(os.environ.get("FILESHARE_PORT", "10021"))
FILES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")
FLAG_FOUND_BUILDING = "flag{f0und_th3_bu1ld1ng}"

MAX_LINE_BYTES = 4096        # bounded reads: no giant lines
IDLE_TIMEOUT = 120           # seconds a client may sit idle
MAX_ACTIVE = 128             # concurrent connections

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
        if not _active.acquire(blocking=False):
            try:
                self.send("421 Too many connections. Try again shortly.\r\n")
            except OSError:
                pass
            return
        try:
            self.request.settimeout(IDLE_TIMEOUT)
            self.session()
        except OSError:
            pass
        finally:
            _active.release()

    def session(self):
        self.send(BANNER)
        user_ok = logged_in = False
        while True:
            line = self.rfile.readline(MAX_LINE_BYTES)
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


if __name__ == "__main__":
    with ThreadingTCPServer(("0.0.0.0", PORT), FileShareHandler) as server:
        print(f"File share serving {len(FILES)} files on port {PORT}", flush=True)
        server.serve_forever()
