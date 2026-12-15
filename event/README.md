# TinkerHub CTF - Full One-Day Event

33 challenges across 6 categories: Network Recon, Web Exploitation,
Steganography, Cryptography, Forensics, and Blue Team. Fully offline at runtime, Dockerized, self-testing.

| Round | # | Notes |
|---|---|---|
| Network Recon | 4 | 1 marked stretch |
| Web Exploitation | 9 | |
| Steganography | 5 | 1 marked stretch |
| Prerequisites | 6 | Beginner skill-builders: 2 Cryptography, 1 Web, 3 Forensics. No story. |
| Extras | 4 | 2 Blue Team (phishing email, Windows log), 2 Web (path traversal, weak JWT). Files from `extras/generate_all.py`. |
| Hard | 5 | 250-300 points: encoded PowerShell, DNS exfiltration, AES-ECB cut and paste, race condition, binary protocol (recon port 5151). |

Plus a story campaign, **Operations** (`/operations`): longer missions that
chain these skills inside a fictional company. Both sets (four operations) are
live, and operations are single-player. Story lives only in
`ctfd-import/operations.yml`; the challenges stay story-free.

Full challenge list, descriptions, point values, flags, and tiered hints are
in `ctfd-import/challenges.yml`. Organizer solve-steps are in `ANSWERS.md`.

## Quick start

1. **Once while online** (before entering the offline lab), pull CTFd/MariaDB/Redis and build the challenge images (also install PyYAML on the host if not present: `pip install pyyaml` or `sudo apt install python3-yaml`; running unit tests in `event/tests/` also uses `aiohttp`):

```bash
cd event
./event.sh prepare
```

2. **On event day (works offline):**

```bash
cd event
./event.sh up
```

This generates `event/.env` secrets (if missing), creates `event/.data/mysql` (or `CTFD_DB_DIR`) for MariaDB persistence, starts CTFd + MariaDB + Redis + `webapp` + `recon` + `board` (`:8001` Operations UI) + `corp/*` (`10021, 10080, 10022, 10090`) + `shell-launcher`/`shell-spawner`, applies Linux bridge isolation rules (prompts for `sudo` once), prompts you for the CTFd admin password (and optional test `player` password), imports all 33 challenges + files with `<SERVER_IP>` filled in, runs automated checks across **all 33 challenge flags + Operations Set 1 & 2 + CTFd**, and prints the exact IP/ports to give participants.

Other commands:
```bash
./event.sh status   # reprint the cheat sheet / show container state
./event.sh test     # rerun just the self-test
./event.sh reset    # restart recon + webapp cleanly (preserves CTFd scores)
./event.sh down     # stop containers and remove bridge isolation rules (keeps DB folder)
./event.sh wipe     # delete ALL CTFd scores/accounts/uploads, DB folder, and .env
```
*(Note: MariaDB writes files inside `event/.data/mysql` as container UID `999`, so `./event.sh wipe` prints a `sudo rm -rf` fallback if run without root.)*

## Putting it on the lab network (45+ participants)

1. Connect the host laptop via **wired Ethernet** to the college lab switch/router (or an enterprise WiFi AP with **client isolation disabled**). Avoid Windows/phone/laptop WiFi hotspots — they cap clients (~8–15) and stall under 45 simultaneous `nmap` scans.
2. Open the firewall for all ports (`8000, 8001, 5000, 7681, 2121, 9200, 7331, 2100, 4444, 8080, 10021, 10080, 10022, 10090`) — **Linux host required** for browser terminal isolation (`ctf-lab-net` sets `enable_icc=false`, which relies on Linux `DOCKER-USER` rules; on macOS/Windows Docker Desktop, browser terminals will time out unless `enable_icc` is removed):
   - Linux (ufw): `sudo ufw allow 8000/tcp 8001/tcp 5000/tcp 7681/tcp 2121/tcp 9200/tcp 7331/tcp 2100/tcp 4444/tcp 8080/tcp 10021/tcp 10080/tcp 10022/tcp 10090/tcp`
3. Run `./event.sh up` - if the host IP changed since rehearsal, `import_ctfd.py` automatically patches every challenge description with the new LAN IP without wiping accounts or scores.

**Design note on Round 1:** all recon challenges live on one target host
(many ports), not multiple container IPs simulating a ping-sweep across
several machines. Arbitrary container IPs on a custom docker network are
not reliably reachable from outside the docker host across every
Docker/Podman/Docker-Desktop setup, and giving containers real per-host LAN
IPs would need a macvlan network, which is fragile on WiFi adapters. A
single host with several ports is portable everywhere and teaches the same
skills (port scanning, banner grabbing, protocol interaction).

## How CTFd setup & import works

CTFd (`ctfd/ctfd:3.8.9`) runs inside `docker-compose.yml` backed by MariaDB (`db`) and Redis (`cache`) with 8 Gunicorn workers so 45+ concurrent registrations and submissions stay fast. MariaDB stores its data on the host at `event/.data/mysql` by default (override with `CTFD_DB_DIR=/path/to/dir ./event.sh up`), ignored by git, preserved across `down`/`reset`, and removed only on `wipe`.

The Operations campaign (`ctfd-import/operations.yml`, Set 1 *Infiltration* + Set 2 *Nightingale* against `corp-fileshare`, `corp-intranet`, `corp-ops`, and `corp-portal`) is imported into CTFd too, so the scoreboard and admin panel show every player's campaign progress:

- One category per Operation (`Op 1: Opening Move` … `Op 4: Final Entry`), one challenge per stage (100 points). Stages unlock strictly in order (CTFd prerequisites); a locked stage shows as `???`.
- A stage's story fragment is printed at the top of the stage it unlocks. Each set ends with a final (submit the assembled phrase, any capitals, 150 points) that unlocks a debrief with the ending (10 points). Set 2 opens after the Set 1 final.
- The same campaign is still served on `http://<ip>:8001/operations` by the `board` service, which keeps progress only in the player's browser.

`ctfd-import/challenges.yml` is the single source of truth for all 33 challenges. `ctfd-import/import_ctfd.py` runs automatically during `./event.sh up` (or standalone via `python3 ctfd-import/import_ctfd.py <LAN_IP> http://localhost:8000`, requires `PyYAML`):

1. On first run, it prompts (hidden input) for your chosen CTFd `admin` password and initializes CTFd at `/setup`.
2. On subsequent runs, it prompts for that password to log in and re-syncs existing challenges from `challenges.yml` (description with the current `<SERVER_IP>`, points, category, flag, hint text/cost) without touching users or solves. Stale static flags are deleted so a rotated flag stops being accepted; extra hints are left in place (deleting a hint would refund players' unlocks) and a warning is printed.
3. Uploads all challenge attachments from `webapp/static/challenges/` and optionally lets you create a test `player` account (leave blank to skip).

## Browser CLI workspace (`:7681/shell/`)

Logged-in CTFd participants can open `http://<ip>:7681/shell/` for a browser terminal pre-loaded with `nmap`, `nc`, `curl`, `strings`, `file`, `exiftool`, `python3` (+ Pillow), and read-only challenge files in `/challenges`.

- Each CTFd account gets at most **one** locked-down container (`ctf-shell-<slug>-<user_id>-<6hex>`, non-root, read-only rootfs, `cap_drop=ALL`, `ttyd` locked behind a per-container random secret, 256 MB RAM, 0.5 CPU, 64 PIDs max, global cap 50) attached only to `ctf-lab-net` (`internal: true` — reaches `recon` and `webapp`, no LAN/internet egress and no access to MariaDB/Redis).
- **`ctf-lab-net` (`br-ctf-lab`, `10.10.10.0/24`) IP layout & isolation:**
  - `10.10.10.10` = `recon`, `10.10.10.11` = `webapp`, `10.10.10.12` = `shell-launcher`, `10.10.10.13` = `corp-fileshare` (`:10021`), `10.10.10.14` = `corp-intranet` (`:10080`), `10.10.10.15` = `corp-ops` (`:10022`), `10.10.10.16` = `corp-portal` (`:10090`), `10.10.10.128/25` = student shells.
  - On Linux hosts, `enable_icc=false` plus the `CTF-LAB-ISOLATION` chain (hooked into `DOCKER-USER` during `./event.sh up`, prompting once for `sudo`) allows student shells to reach only `10.10.10.10`, `10.10.10.11:5000`, `10.10.10.13:10021`, `10.10.10.14:10080`, `10.10.10.15:10022`, and `10.10.10.16:10090`, and allows `10.10.10.12` to reach student `:7681` — dropping all student↔student and student→launcher traffic. Rules match strictly `-i br-ctf-lab -o br-ctf-lab` (never affect LAN ports or `ufw`/`firewalld`) and are removed by `./event.sh down`.
- The LAN-facing `shell-launcher` runs non-root and read-only with **no** Docker socket mount and enforces same-origin `Origin` checks on WebSockets, `POST /shell/login`, and `POST /shell/stop`; only the internal-only `shell-spawner` (on `spawner-net`) touches `/var/run/docker.sock` and refuses any non-hardcoded container config.
- **Inline `/shell/login`:** Logging in from `:7681/shell/` authenticates against CTFd server-side and redirects straight back to `/shell/` (instead of CTFd's `/challenges`). Rate-limited to 10 attempts/60s per `(IP, username)` + 120/60s per IP, and blocked with `403` from `10.10.10.0/24`.
- Containers start on demand and are removed immediately on `exit`, closing the browser tab, or **Stop Terminal**; they are also reaped on CTFd sign-out, 15 minutes of inactivity, or 90 minutes max lifetime.

## Hosting from your own Windows PC

`event.sh` needs a Linux Docker host (it installs the browser-terminal isolation rules with `iptables`). On Windows use WSL2 with Docker Engine installed **inside** Ubuntu, not Docker Desktop (Docker Desktop's engine runs in its own VM, where those rules cannot be applied, so browser terminals cannot reach the targets):

1. Quit Docker Desktop (or turn off its WSL integration). In PowerShell as admin: `wsl --install -d Ubuntu`, then open Ubuntu.
2. Install Docker Engine in Ubuntu ([docs.docker.com/engine/install/ubuntu](https://docs.docker.com/engine/install/ubuntu/)), then `sudo usermod -aG docker $USER`, close and reopen Ubuntu, and run `sudo service docker start`.
3. `sudo apt install -y python3-yaml git`, clone the repo inside Ubuntu (not under `/mnt/c`), `cd ctf-workshop/event`, `./event.sh prepare`.
4. Players at home: `./event.sh quick-tunnel` and send them the CTFd link it prints. Everything they need is behind HTTPS links (CTFd, browser terminal, web portal, intranet, Nightingale portal); `nc`, `ssh` and `nmap` run in the browser terminal. Keep the PC awake and on power.

Not tested on WSL2 by the maintainers yet: do a dry run with a friend first. If `./event.sh` stops at `bridge-nf-call-iptables`, run `sudo modprobe br_netfilter` and try again.

## Optional permanent Cloudflare Named Tunnel (8+ hours, fixed URLs)

If you want permanent HTTPS links that stay identical all day (no local `cloudflared` install needed — runs via `docker-compose.tunnel.yml`):

1. In Cloudflare Zero Trust -> **Networks** -> **Tunnels** -> **Create a tunnel** -> **Cloudflared**, copy the tunnel token (`eyJ...`).
2. Add **5 Public Hostnames** in this exact order (specific `/shell/*` path rule first):
   - `ctf.yourdomain.com` path `/shell/*` -> `http://shell-launcher:7681`
   - `ctf.yourdomain.com` (no path) -> `http://ctfd:8000`
   - `portal.yourdomain.com` (no path) -> `http://webapp:5000` *(disable Cloudflare WAF / Bot Fight Mode on `portal.yourdomain.com` so `ch8` SQLi & `ch9` XSS payloads aren't blocked)*.
   - `intranet.yourdomain.com` -> `http://corp-intranet:10080` and `nightingale.yourdomain.com` -> `http://corp-portal:10090` (Operations websites; same WAF note, the helpdesk is an SQL injection target).
3. Add these lines to `event/.env`:
   ```env
   CLOUDFLARE_TUNNEL_TOKEN=eyJ...
   CTFD_PUBLIC_URL=https://ctf.yourdomain.com
   PORTAL_PUBLIC_URL=https://portal.yourdomain.com
   INTRANET_PUBLIC_URL=https://intranet.yourdomain.com
   NIGHTINGALE_PUBLIC_URL=https://nightingale.yourdomain.com
   ```
4. Rebuild `shell-launcher` once (`docker compose build shell-launcher`), then run `./event.sh up` as usual. `event.sh` auto-detects `CLOUDFLARE_TUNNEL_TOKEN`, starts `cloudflared` (`restart: unless-stopped`), enables `REVERSE_PROXY=true` / `TRUST_PROXY_HEADERS=1` (with `TRUSTED_PROXY_HOSTS=cloudflared`) so each student keeps their own rate-limit bucket, and rewrites challenge links in CTFd to your HTTPS URLs. Because `recon` runs inside `ctf-lab-net`, students scan `10.10.10.10` from the browser terminal without exposing raw TCP ports publicly.

> **Client-IP trust:** Both `shell-launcher` and CTFd (`lan_ratelimit`'s `TrustedProxyHeaderFilter`) only believe `CF-Connecting-IP` / `X-Forwarded-For` / `X-Forwarded-Proto` when the TCP peer is one of `TRUSTED_PROXY_HOSTS` (compose service names, resolved via Docker DNS). A participant who hits `:7681` or `:8000` directly is rate-limited by their real socket address regardless of what headers they send.

### No domain? Zero-account Quick Tunnel

If you don't own a domain or Cloudflare account, run:

```bash
cd event
docker compose build shell-launcher
./event.sh quick-tunnel
```

This starts `nginx:alpine` (the launcher's `TRUSTED_PROXY_HOSTS=tunnel-proxy,tunnel-ctf`; combining CTFd `/` and shell `/shell/` onto one `trycloudflare.com` link so cookies work) plus a second `trycloudflare.com` link for the web portal (`:5000`), and automatically rewrites all challenge links in CTFd. Keep the host laptop awake (sleep disabled) — quick-tunnel URLs stay valid as long as the tunnel containers keep running, and if one ever restarts you can re-run `./event.sh quick-tunnel` to refresh CTFd links in seconds without losing scores. Because `trycloudflare.com` uses Cloudflare's shared edge (where WAF cannot be disabled), if a `ch8` SQLi or `ch9` XSS payload is ever blocked on the quick tunnel, participants can hit `http://10.10.10.11:5000` from the browser terminal or use a Named Tunnel with WAF disabled on `portal`.

## Architecture & Security Design Decisions (Why It's Built This Way)

### 1. Shared-NAT College WiFi Headroom
On campus WiFi or behind a single lab NAT router, **45–50 participants (and `loadtest.py --users 45`) all appear from the same source IP**. Tight per-IP limits would lock out the whole room, so limits are scoped carefully:

| Component | Limit & Scope | Why |
|---|---|---|
| **CTFd (`:8000`)** | `120` POSTs / `60s` per IP on `/register` and `/login` (`lan_ratelimit`); flag attempts are per account | Prevents 45 simultaneous registrations/logins behind one NAT IP from hitting CTFd's default tight IP throttle. |
| **Shell Launcher (`:7681`)** | `120` / `60s` per IP **+** `10` / `60s` per `(IP, username)`; `MAX_WS_PER_USER = 4` per CTFd account | Keeps shared-NAT room logins working while stopping password brute-force against any single username and capping open terminal tabs per user. |
| **Recon (`:2100,:4444,:8080`, etc.)** | **Split concurrency cap:** `16` per IP from `10.10.10.128/25` vs `96` per IP from NAT/LAN/`127.0.0.1` (`MAX_ACTIVE_PER_PORT = 128`), `MAX_SESSION_SEC = 60`, `MAX_FTP_COMMANDS = 64` | Browser shells each have a unique IP in `10.10.10.128/25` (never NAT'd), so `16`/IP stops one student container from hoarding slots. Direct NAT laptops and `loadtest.py --users 45` share 1 IP, so they get `96` slots (reserving `32` of `128` for browser shells), while the 60s total deadline and 64-command FTP cap prevent slow-drip holds. |
| **Webapp (`:5000`)** | No per-IP rate limit | Keeps all 9 web challenges responsive for 45+ NAT'd browsers without blocking burst requests (`ch4` JS fetch, `ch9` retries). |

### 2. Cloudflare Tunnel & Web Exploitation Trade-offs
- **Intentional vulnerabilities vs headers on `webapp`:** `ch5`/`ch6`/`ch9` require browser JS (`document.cookie`) and editable cookies over both HTTP LAN and HTTPS Cloudflare, and `ch3` hides a flag inside an HTML comment. Therefore `webapp` deliberately sets **no** `HttpOnly`, `Secure`, or restrictive CSP on challenge routes, while setting `Cache-Control: no-store, no-transform` on non-static routes so Cloudflare neither caches dynamic challenge state nor strips HTML comments.
- **Same-origin & proxy trust on `shell-launcher`:** `_check_same_origin()` validates both `scheme` and `netloc`, accepting `Origin: https://...` on plain-HTTP backend requests **only** when `TRUST_PROXY_HEADERS=1`, the peer IP matches `TRUSTED_PROXY_HOSTS` (`cloudflared` or `tunnel-proxy,tunnel-ctf`), and `X-Forwarded-Proto: https` is present. `CF-Connecting-IP` and right-to-left `X-Forwarded-For` are likewise trusted only from `TRUSTED_PROXY_HOSTS`, because ports `7681`/`8000` remain LAN-published for hybrid use.
- **Nginx WebSocket upgrade mapping & recon hint:** `tunnel/nginx.conf` uses `map $http_upgrade $connection_upgrade` so regular HTTP requests aren't forced to `Connection: upgrade`, and `webapp/templates/index.html` points players to `10.10.10.10` in the browser terminal (never "this server's IP", which in tunnel mode is Cloudflare's edge).

### 3. Student Sandbox & Host Isolation
- **Two-chain firewall (`DOCKER-USER` + `INPUT`) + IPv6 disabled:** Setting `enable_icc: "false"` on `ctf-lab-net` isolates student containers from each other; `CTF-LAB-ISOLATION` (`DOCKER-USER`) opens only student→`10.10.10.10`, student→`10.10.10.11:5000`, and `10.10.10.12`→student`:7681`. Because host-bound services (`10.10.10.1`) hit `INPUT` and DNAT'd published ports (`10.10.10.1:8000` / `:7681`) leave `br-ctf-lab` via `FORWARD`, `event.sh` also installs `CTF-LAB-INPUT` on `INPUT -i br-ctf-lab`, an explicit `DOCKER-USER` egress drop (`-i br-ctf-lab ! -o br-ctf-lab -s 10.10.10.128/25 -j DROP`), and disables IPv6 on `br-ctf-lab`. *(Linux is required because `enable_icc=false` drops all `ctf-lab-net` traffic without Linux `DOCKER-USER` rules.)*
- **Spawner isolation & binary pinning:** Only `shell-spawner` touches `/var/run/docker.sock` (no published ports, hardcoded image/caps/read-only rootfs/`nosuid,nodev` tmpfs, global `_spawn_guard` preventing `MAX_CONTAINERS=50` races, 10s socket timeout). `workspace/Dockerfile` pins `ttyd` `1.7.7` by SHA-256 checksum.

### 4. Cross-Port XSS, DoS & Operational Safeguards
- **Cross-port `:5000/ch9/search` containment (LAN mode):** Because browsers share cookies across ports on one host IP, `shell-launcher` rejects duplicate `session` cookies (blocks `Path=/shell` cookie tossing from `:5000`) and blocks `Sec-Fetch-Site: same-site`/`cross-site` on `/shell/term/` (prevents cross-port container spawning while permitting `same-origin` iframes and CLI/test clients).
- **Webapp SQLite DoS bounds:** Beyond `PRAGMA query_only = ON` and the `200 × 1000` VM step budget, `get_db()` sets `SQLITE_LIMIT_LENGTH = 4096` so `zeroblob()`/`randomblob()` payloads cannot OOM-kill Gunicorn, and `/login` catches `sqlite3.Error` so malformed syntax returns a form error instead of HTTP 500.
- **Ops dashboard, lifecycle & container cleanup:** `dashboard.py` enforces strict `Host` (`127.0.0.1:<port>`/`localhost:<port>`) and `Origin` checks against DNS rebinding. `ShellManager` synchronizes WebSocket tracking under `_lock_for(user_id)` (preventing a closing tab from killing a live replacement session), cleans up failed boots immediately, and isolates per-user exceptions in `reap_once()`. `event.sh` refuses to overwrite a missing `.env` when `.data/mysql` already exists (avoids breaking DB auth), scopes `umask 077` to a subshell, stores dashboard PID/log files in `${XDG_RUNTIME_DIR:-./.data}`, and passes `--remove-orphans` on `up` so switching back from `quick-tunnel` doesn't leave proxy-less orphan tunnels running.

## Pre-event testing checklist

- [ ] While online, run `./event.sh prepare` to cache all container images (including `ctf-student-shell`).
- [ ] `./event.sh up` passes `selftest.py`, prompts for your CTFd password, and imports all 33 challenges.
- [ ] From a **second device** on the same network (not the host laptop),
      confirm you can: `nmap` the host IP, `nc` into port 7331, load
      `http://<ip>:5000`, register/submit a test flag on `http://<ip>:8000`,
      and open `http://<ip>:7681/shell/` while logged in.
- [ ] Firewall rules applied on the host laptop for all 9 ports (including `8000` and `7681`).
- [ ] Do one full read-through of `ctfd-import/challenges.yml` hints for
      typos/clarity - these are what participants see, unlike `ANSWERS.md`.
- [ ] After a dry run, run `./event.sh wipe` (clears test accounts/scores)
      then `./event.sh up` before participants arrive; during the event, use
      only `./event.sh reset` so CTFd scores are preserved.

## Folder structure

```
event/
├── event.sh                    # prepare / up / reset / wipe / test
├── selftest.py                 # automated check of all 33 flags, Operations & CTFd
├── docker-compose.yml          # recon + webapp + ctfd + db + cache + board + corp/* + shell
├── board/                      # Operations Set 1 & 2 board (:8001)
├── corp/                       # Operations targets (fileshare, intranet, ops SSH, portal)
├── recon/                      # Round 1 target (6 TCP ports, stdlib only)
├── webapp/                     # Round 2 Flask+Gunicorn app + stego + prerequisite files
├── stego/                      # Round 3 file generator + decode tools
├── spy/                        # Prerequisite file generator
├── extras/                     # Extras + Hard challenge file generator
├── shell/                      # Browser CLI workspace, unprivileged launcher, internal spawner
├── ctfd-import/
│   ├── challenges.yml          # participant-facing text: descriptions + hints
│   ├── operations.yml          # Operations Set 1 & 2 campaign
│   └── import_ctfd.py          # interactive CTFd setup + challenge importer
├── ANSWERS.md                  # organizer-only: solve steps + flags
└── README.md                   # this file
```
