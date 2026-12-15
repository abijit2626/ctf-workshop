# CLAUDE.md

TinkerHub CTF is an offline-first, beginner-friendly capture-the-flag workshop built for a college security study jam (45+ participants).

## Repo Layout & Branches

- `demo/` — 4-challenge working pitch slice (`./demo.sh up`). Keep separate from `event/`.
- `event/` — Full 33-challenge event (Network Recon 5, Web Exploitation 13, Steganography 5, Cryptography 3, Forensics 3, Blue Team 4) plus the Operations campaign.
- Branches: `main` (base), `test` (active 45+ CTFd stack + per-user browser CLI workspace), `origin/challenge-board` (alternative lightweight board).
- **Single source of truth:** `event/ctfd-import/challenges.yml` must stay in sync with `event/recon/service.py`, `event/webapp/app.py`, `event/selftest.py`, and `event/ANSWERS.md`.

## Runtime Architecture (`event/docker-compose.yml`)

Seven static services plus dynamic per-user sibling containers (`ctf-shell-<slug>-<user_id>-<6hex>`):

| Service / Container | Ports | Networks | Role |
|---|---|---|---|
| `ctfd` (`ctfd/ctfd:3.8.9`) | `8000` | `default`, `ctfd-net` | Scoreboard, accounts, 8 Gunicorn workers |
| `db` (`mariadb:10.11`) | — | `ctfd-net` (`internal: true`) | CTFd database (`${CTFD_DB_DIR:-./.data/mysql}` host folder) |
| `cache` (`redis:7-alpine`) | — | `ctfd-net` (`internal: true`) | CTFd sessions/cache |
| `webapp` (Flask + Gunicorn) | `5000` | `default`, `lab-net` (`10.10.10.11`) | 13 vulnerable web routes (`ch1`–`ch13`) + `/dossier` + `/static/challenges/` |
| `recon` (Python sockets) | `2121,9200,7331,2100,4444,8080,5151` | `default`, `lab-net` (`10.10.10.10`) | Round 1 TCP targets (`request_queue_size=128`) |
| `board` (Flask + Gunicorn) | `8001` | `default` | Operations Set 1 & 2 dossier UI (`/operations`) |
| `corp-fileshare` (Python sockets) | `10021` | `default`, `lab-net` (`10.10.10.13`) | Operations Set 1 anonymous file share (`_ip_limit` 16/96) |
| `corp-intranet` (Flask + Gunicorn) | `10080` | `default`, `lab-net` (`10.10.10.14`) | Operations Set 1 & 2 intranet (`intranet_session` cookie) |
| `corp-ops` (OpenSSH, read-only) | `10022` | `default`, `lab-net` (`10.10.10.15`) | Operations Set 2 shared SSH box (`MaxStartups 64:30:128`) |
| `corp-portal` (Flask + Gunicorn) | `10090` | `default`, `lab-net` (`10.10.10.16`) | Operations Set 2 Nightingale portal (`portal_session` cookie) |
| `shell-launcher` (`aiohttp`) | `7681` | `default`, `lab-net` (`10.10.10.12`), `spawner-net` | CTFd-authed `/shell/` UI + WS proxy + 30s reaper |
| `shell-spawner` (`http.server`) | — | `spawner-net` (`internal: true`) | Hardcoded-policy container spawner (`docker.sock`) |
| `ctf-shell-*` (`ctf-student-shell:latest`) | — | `ctf-lab-net` (`internal: true`) | Per-user `ttyd` CLI (`nmap`, `nc`, `curl`, `ssh`, `git`, `unzip`, `exiftool`, `strings`, `file`, `python3`+PIL, `/challenges`) |

## Security Invariants (Do Not Regress)

- **Docker socket isolation:** ONLY `shell-spawner` mounts `/var/run/docker.sock`, has no published ports, requires `Authorization: Bearer <SPAWNER_SECRET>` on `POST`/`DELETE` when `SPAWNER_SECRET` is set, and ignores caller image/mount/cap inputs; `ContainerSpawner._spawn_guard` serializes `MAX_CONTAINERS=50` checks across concurrent users. `shell-launcher` stays non-root (`USER app`), `read_only: true`, `cap_drop: [ALL]`, and without `docker.sock`.
- **Student container sandbox & host isolation:** Attached ONLY to `ctf-lab-net` (`internal: true` — reaches `recon` and `webapp`, never `ctfd`/`db`/`cache`/LAN/internet). Runs non-root `player`, `cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true` with `tmpfs` `/home/player` (`rw,nosuid,nodev,size=32m`) & `/tmp` (`rw,noexec,nosuid,nodev,size=16m`), `mem_limit="256m"`, `nano_cpus=500_000_000`, `pids_limit=64`, and `ttyd -W -q -c player:<random>` (binary SHA-256 verified in `workspace/Dockerfile`). `ctf-lab-net` (`br-ctf-lab`) sets `enable_icc: "false"` and `event.sh` installs `CTF-LAB-ISOLATION` in `DOCKER-USER` (student→`10.10.10.10`, student→`10.10.10.11:5000`, student→`10.10.10.13:10021`, `10.10.10.14:10080`, `10.10.10.15:10022`, `10.10.10.16:10090`, `10.10.10.12`→student`:7681`), an explicit `DOCKER-USER` egress drop (`-i br-ctf-lab ! -o br-ctf-lab -s 10.10.10.128/25 -j DROP` for DNAT'd published ports), `CTF-LAB-INPUT` in `INPUT -i br-ctf-lab` (blocks student→`10.10.10.1` host services), and disables IPv6 on `br-ctf-lab`.
- **Cross-port XSS/CSRF & Cloudflare compatibility:** `webapp` has intentional Reflected XSS on `:5000/ch9/search` and cookies/SQLi/comments challenges (`ch1`–`ch9`). **Never** add `HttpOnly`/`Secure` to `webapp` challenge cookies or a restrictive CSP to `webapp`, or `ch5`/`ch6`/`ch9` break; `webapp` sets `Cache-Control: no-store, no-transform` on non-static routes so Cloudflare neither caches challenge pages nor strips `ch3`'s HTML comment. In LAN mode, browsers share CTFd's `session` cookie across ports (`corp-intranet` and `corp-portal` use distinct `intranet_session` / `portal_session` cookie names so logging into them never clobbers CTFd): `shell-launcher` rejects duplicate `session` cookies (blocks `:5000` cookie tossing), blocks `Sec-Fetch-Site: same-site`/`cross-site` on `/shell/term/` (allows `same-origin` iframes and absent/`none` test clients), enforces `_check_same_origin()` (scheme + netloc, using `X-Forwarded-Proto` only from `TRUSTED_PROXY_HOSTS` so `https://` Cloudflare origins work), restricts `ALLOWED_SUBPATHS = {"", "token", "ws"}`, and sends `X-Frame-Options: SAMEORIGIN` + `Content-Security-Policy: frame-ancestors 'self'`.
- **Immediate shell cleanup:** `ttyd -q` + `ShellManager` (`register_ws`/`disconnect_ws`/`_stop_locked` synchronized under `_lock_for(user_id)`, `MAX_WS_PER_USER = 4`) stop and remove containers on `exit`, last tab close, or `POST /shell/stop` without letting a closing tab kill a live replacement tab. Boot timeouts in `ensure_container()` clean up via `spawner.stop()`, `AUTH_ERROR` prevents `reap_once()` from killing active shells on transient CTFd 5xx/timeouts, and per-user reap errors do not abort sweeping other sessions. Shells mid-boot are protected from `sweep()` by `ShellManager._starting` and `SWEEP_GRACE_SEC` (30s).
- **Webapp SQLite safety:** `init_db()` and `init_ch13()` run at module import time (required for Gunicorn workers); `ch13` wallets live in `/dev/shm/ch13_wallets.db` (`CH13_DB` overrides) and its slow redeem step is capped by `GATEWAY_SLOTS` (3 per worker) so the race challenge cannot exhaust web threads; `get_db()` sets `PRAGMA query_only = ON`, `MAX_SQL_PROGRESS_CALLS = 200` (×1000 VM steps), and `SQLITE_LIMIT_LENGTH = 4096` (bounds `zeroblob`/`randomblob` memory DoS), and `/login` catches `sqlite3.Error` (not just `OperationalError`).
- **Shared-NAT WiFi headroom & anti-DoS (do not lower per-IP limits below room size):** College WiFi/NAT puts 45+ participants (and `loadtest.py` puts all simulated users) behind 1 source IP. Current budgets balance NAT headroom against abuse:
  - `ctfd`: `ctfd-plugins/lan_ratelimit` raises `/register` and `/login` to `120/60s` per IP and wraps WSGI with `TrustedProxyHeaderFilter` (strips/sanitizes `X-Forwarded-*`/`CF-Connecting-IP` unless `REMOTE_ADDR` is in `TRUSTED_PROXY_HOSTS`); flag attempts are per-account.
  - `shell-launcher`: `POST /shell/login` blocks `10.10.10.0/24` (`403`) and caps at `10/60s` per `(IP, username)` + `120/60s` per IP, with stale-key eviction (`RATE_STORE_SWEEP_AT = 1024`). Only trusts `CF-Connecting-IP`/`X-Forwarded-For` (right-to-left) when `TRUST_PROXY_HEADERS=1` **and** peer IP resolves to `TRUSTED_PROXY_HOSTS` (`cloudflared` / `tunnel-proxy,tunnel-ctf`).
  - `recon`: splits per-IP concurrency (`_ip_limit()`) between `10.10.10.128/25` unique student containers (`MAX_ACTIVE_PER_STUDENT_IP = 16`) and NAT/LAN/`127.0.0.1` (`MAX_ACTIVE_PER_NAT_IP = 96`, reserving 32/128 `MAX_ACTIVE_PER_PORT` slots for browser shells), plus `MAX_SESSION_SEC = 60` and `MAX_FTP_COMMANDS = 64` to block slow-drip holds.
  - `webapp`: no per-IP rate limit.
- **Ops dashboard & operational lifecycle:** `dashboard.py` binds to `127.0.0.1` and enforces strict `Host` (`127.0.0.1:<port>`/`localhost:<port>`) + `Origin` checks against DNS rebinding. `event.sh` uses `${XDG_RUNTIME_DIR:-./.data}` for dashboard PID/log files, refuses to regenerate `.env` if `.data/mysql` already exists (avoids mismatched `CTFD_DB_PASSWORD`), runs `umask 077` in a subshell, and uses `dc up -d --remove-orphans` so switching from `quick-tunnel` to `up` removes orphan tunnel containers.
- **Importer is the sync path:** re-running `import_ctfd.py` re-syncs description, points, category, static flag (stale flags deleted) and hint text/cost from `challenges.yml`; extra hints are never auto-deleted (would refund unlocks).
- **No hardcoded secrets:** `event/ctfd-import/import_ctfd.py` must prompt via `getpass`; never commit `event/.env` (`.gitignore` excludes it).

## Commands (`cd event`)

- `./event.sh prepare` — Run once online: pulls `ctfd/db/cache`, builds `recon`, `webapp`, `shell-launcher`, `shell-spawner`, and `ctf-student-shell:latest`.
- `./event.sh up` — Offline-safe start: generates `.env` if missing, boots stack, runs `import_ctfd.py` (prompts for CTFd passwords, backfills/updates `<SERVER_IP>`), then runs `selftest.py` (its shell login check needs a set-up CTFd).
- `./event.sh reset` — Restarts only `recon` and `webapp` + runs `selftest.py` (preserves CTFd accounts/scores).
- `./event.sh test` / `./event.sh status` / `./event.sh down` — Self-test, status/cheat sheet, clean stop.
- `python3 -m unittest discover -s tests` (from `event/`, needs `aiohttp` and `PyYAML`; no Docker or CTFd required) — unit tests for launcher/spawner/importer logic.
- `./event.sh wipe` — Interactive confirmation, then deletes all volumes (`${CTFD_DB_DIR:-./.data/mysql}`, uploads, logs) and `.env`.

## Known Gotchas

- `aiohttp.ClientSession()` in `event/shell/launcher/app.py` must be created inside the `on_startup` async hook (calling it synchronously in `create_app()` raises `RuntimeError: no running event loop` in `aiohttp 3.11`), and must use `cookie_jar=aiohttp.DummyCookieJar()` so CTFd's `Set-Cookie` on 302 redirects cannot poison the shared client across users.
- `ttyd` `1.7.7` is not in Debian bookworm/trixie apt; `event/shell/workspace/Dockerfile` fetches the official static `ttyd.1.7.7` release binary. `ttyd` requires `-W` (writable), `-q` (exit on disconnect), and WebSocket subprotocol `protocols=("tty",)` relaying both `TEXT` and `BINARY` frames.
- `CTFdClient.upload_file()` must include `("nonce", self.csrf_nonce)` inside the `multipart/form-data` fields (not just the `CSRF-Token` header) or CTFd returns HTTP `403`.
- Keep `recon/service.py` line reads bounded (`MAX_LINE_BYTES = 4096`, `MAX_HTTP_HEADERS = 64`), sockets timed out (`5s` banners, `MAX_SESSION_SEC = 60` total interactive deadline), FTP loops capped (`MAX_FTP_COMMANDS = 64`), and `_ip_limit()` split between `10.10.10.128/25` (`16`) and NAT/LAN (`96`).
- Because `event/tests/test_launcher.py` needs `aiohttp` and `WebappHardeningTests`/`HardChallengeTests` in `event/tests/test_hardening.py` need `flask` and `cryptography`, running `unittest discover` on a bare host fails importing `test_launcher.py` and skips the Flask HTTP assertions unless `aiohttp`/`flask` are installed; stdlib tests (`test_import_reconcile.py`, `test_spawner.py`, and dashboard/recon/SQLite tests in `test_hardening.py`) run with zero third-party deps beyond `PyYAML`.
