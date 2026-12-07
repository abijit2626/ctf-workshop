# CLAUDE.md

TinkerHub CTF is an offline-first, beginner-friendly capture-the-flag workshop built for a college security study jam (45+ participants).

## Repo Layout & Branches

- `demo/` — 4-challenge working pitch slice (`./demo.sh up`). Keep separate from `event/`.
- `event/` — Full 18-challenge event (Network Recon 4, Web Exploitation 9, Steganography 5).
- Branches: `main` (base), `test` (active 45+ CTFd stack + per-user browser CLI workspace), `origin/challenge-board` (alternative lightweight board).
- **Single source of truth:** `event/ctfd-import/challenges.yml` must stay in sync with `event/recon/service.py`, `event/webapp/app.py`, `event/selftest.py`, and `event/ANSWERS.md`.

## Runtime Architecture (`event/docker-compose.yml`)

Seven static services plus dynamic per-user sibling containers (`ctf-shell-<slug>-<user_id>-<6hex>`):

| Service / Container | Ports | Networks | Role |
|---|---|---|---|
| `ctfd` (`ctfd/ctfd:latest`) | `8000` | `default`, `ctfd-net` | Scoreboard, accounts, 8 Gunicorn workers |
| `db` (`mariadb:10.11`) | — | `ctfd-net` (`internal: true`) | CTFd database (`${CTFD_DB_DIR:-./.data/mysql}` host folder) |
| `cache` (`redis:7-alpine`) | — | `ctfd-net` (`internal: true`) | CTFd sessions/cache |
| `webapp` (Flask + Gunicorn) | `5000` | `default`, `lab-net` (`10.10.10.11`) | 9 vulnerable web routes + `/static/challenges/` |
| `recon` (Python sockets) | `2121,9200,7331,2100,4444,8080` | `default`, `lab-net` (`10.10.10.10`) | Round 1 TCP targets (`request_queue_size=128`) |
| `shell-launcher` (`aiohttp`) | `7681` | `default`, `lab-net` (`10.10.10.12`), `spawner-net` | CTFd-authed `/shell/` UI + WS proxy + 30s reaper |
| `shell-spawner` (`http.server`) | — | `spawner-net` (`internal: true`) | Hardcoded-policy container spawner (`docker.sock`) |
| `ctf-shell-*` (`ctf-student-shell:latest`) | — | `ctf-lab-net` (`internal: true`) | Per-user `ttyd` CLI (`nmap`, `nc`, `curl`, `exiftool`, `strings`, `file`, `python3`+PIL, `/challenges`) |

## Security Invariants (Do Not Regress)

- **Docker socket isolation:** ONLY `shell-spawner` mounts `/var/run/docker.sock`, has no published ports, and ignores caller image/mount/cap inputs. `shell-launcher` must stay non-root (`USER app`), `read_only: true`, `cap_drop: [ALL]`, and without `docker.sock`.
- **Student container sandbox:** Attached ONLY to `ctf-lab-net` (`internal: true` — reaches `recon` and `webapp`, never `ctfd`/`db`/`cache`/LAN/internet). Runs non-root `player`, `cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true` with `tmpfs` `/home/player` (32m) & `/tmp` (16m), `mem_limit="256m"`, `nano_cpus=500_000_000`, `pids_limit=64`, and `ttyd -W -q -c player:<random>`. `ctf-lab-net` (`br-ctf-lab`) sets `enable_icc: "false"` and `event.sh` installs `CTF-LAB-ISOLATION` in `DOCKER-USER` allowing only student→`10.10.10.10`, student→`10.10.10.11:5000`, and `10.10.10.12`→student`:7681` (blocking student↔student and student→launcher).
- **Cross-port XSS/CSRF protection:** `webapp` has intentional Reflected XSS on `:5000/ch9/search`, and browsers share CTFd's session cookie across ports. `shell-launcher` must enforce `_check_same_origin()` on WebSocket upgrades and `POST /shell/stop`, restrict `ALLOWED_SUBPATHS = {"", "token", "ws"}`, and send `X-Frame-Options: SAMEORIGIN` + `Content-Security-Policy: frame-ancestors 'self'`.
- **Immediate shell cleanup:** `ttyd -q` + `ShellManager.disconnect_ws()` stop and remove the container immediately on `exit`, tab close, or `POST /shell/stop`. `AUTH_ERROR` sentinel prevents `reap_once()` from killing active shells on transient CTFd 5xx/timeouts (reaps only on explicit `None` / 401 / 403, idle > 15m, or lifetime > 90m). A shell that is still booting is protected from `sweep()` twice over: the launcher passes `ShellManager._starting` names as `keep`, and the spawner skips any container younger than `SWEEP_GRACE_SEC` (30s).
- **Webapp SQLite safety:** `init_db()` runs at module import time (required for Gunicorn workers), and `get_db()` sets `PRAGMA query_only = ON` so `ch8` SQLi cannot mutate or drop `users`.
- **Service hardening & anti-DoS:** `recon` and `webapp` run non-root with `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, and memory/PID limits; `recon` caps each port at `MAX_ACTIVE_PER_PORT = 128` connections; `webapp` `get_db()` aborts SQL after 200×1000 VM steps; `shell-launcher` `POST /shell/login` returns 403 for `10.10.10.0/24` and 429 after 10 attempts/60s per `(IP, user)` or 120/60s per IP; `ctfd-plugins/lan_ratelimit` raises CTFd `/register` and `/login` to 120/60s per IP for shared-IP lab networks. `shell-launcher` honours `CF-Connecting-IP`/`X-Forwarded-For` only when `TRUST_PROXY_HEADERS=1` **and** the TCP peer is in `TRUSTED_PROXY_HOSTS` (ports 7681/8000 stay LAN-published, so never trust those headers from arbitrary peers); its rate-limit stores evict idle keys, and `shell-launcher`/`shell-spawner` carry `mem_limit`/`pids_limit`.
- **Importer is the sync path:** re-running `import_ctfd.py` re-syncs description, points, category, static flag (stale flags deleted) and hint text/cost from `challenges.yml`; extra hints are never auto-deleted (would refund unlocks).
- **No hardcoded secrets:** `event/ctfd-import/import_ctfd.py` must prompt via `getpass`; never commit `event/.env` (`.gitignore` excludes it).

## Commands (`cd event`)

- `./event.sh prepare` — Run once online: pulls `ctfd/db/cache`, builds `recon`, `webapp`, `shell-launcher`, `shell-spawner`, and `ctf-student-shell:latest`.
- `./event.sh up` — Offline-safe start: generates `.env` if missing, boots stack, runs `selftest.py`, runs `import_ctfd.py` (prompts for CTFd passwords, backfills/updates `<SERVER_IP>`).
- `./event.sh reset` — Restarts only `recon` and `webapp` + runs `selftest.py` (preserves CTFd accounts/scores).
- `./event.sh test` / `./event.sh status` / `./event.sh down` — Self-test, status/cheat sheet, clean stop.
- `python3 -m unittest discover -s tests` (from `event/`, needs `aiohttp` and `PyYAML`; no Docker or CTFd required) — unit tests for launcher/spawner/importer logic.
- `./event.sh wipe` — Interactive confirmation, then deletes all volumes (`${CTFD_DB_DIR:-./.data/mysql}`, uploads, logs) and `.env`.

## Known Gotchas

- `aiohttp.ClientSession()` in `event/shell/launcher/app.py` must be created inside the `on_startup` async hook (calling it synchronously in `create_app()` raises `RuntimeError: no running event loop` in `aiohttp 3.11`), and must use `cookie_jar=aiohttp.DummyCookieJar()` so CTFd's `Set-Cookie` on 302 redirects cannot poison the shared client across users.
- `ttyd` `1.7.7` is not in Debian bookworm/trixie apt; `event/shell/workspace/Dockerfile` fetches the official static `ttyd.1.7.7` release binary. `ttyd` requires `-W` (writable), `-q` (exit on disconnect), and WebSocket subprotocol `protocols=("tty",)` relaying both `TEXT` and `BINARY` frames.
- `CTFdClient.upload_file()` must include `("nonce", self.csrf_nonce)` inside the `multipart/form-data` fields (not just the `CSRF-Token` header) or CTFd returns HTTP `403`.
- Keep `recon/service.py` line reads bounded (`MAX_LINE_BYTES = 4096`, `MAX_HTTP_HEADERS = 64`) and sockets timed out (`5s` banners, `30s` interactive).
