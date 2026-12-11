# TinkerHub CTF - Full One-Day Event

18 challenges across 3 rounds: Network Recon, Web Exploitation, and
Steganography. Fully offline at runtime, Dockerized, self-testing.

| Round | # | Notes |
|---|---|---|
| Network Recon | 4 | 1 marked stretch |
| Web Exploitation | 9 | |
| Steganography | 5 | 1 marked stretch |

Full challenge list, descriptions, point values, flags, and tiered hints are
in `ctfd-import/challenges.yml`. Organizer solve-steps are in `ANSWERS.md`.

## Quick start

1. **Once while online** (before entering the offline lab), pull CTFd/MariaDB/Redis and build the challenge images (also install PyYAML on the host if not present: `pip install pyyaml` or `sudo apt install python3-yaml`):

```bash
cd event
./event.sh prepare
```

2. **On event day (works offline):**

```bash
cd event
./event.sh up
```

This generates `event/.env` secrets (if missing), creates `event/.data/mysql` (or `CTFD_DB_DIR`) for MariaDB persistence, starts all 7 services (`ctfd`, `db`, `cache`, `webapp`, `recon`, `shell-launcher`, `shell-spawner`), applies Linux bridge isolation rules (prompts for `sudo` once), runs automated checks across **all 18 flags**, prompts you for the CTFd admin password (and optional test `player` password), imports all 18 challenges + files with `<SERVER_IP>` filled in, and prints the exact IP/ports to give participants.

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
2. Open the firewall for all 9 ports (`8000, 5000, 7681, 2121, 9200, 7331, 2100, 4444, 8080`):
   - Linux (ufw): `sudo ufw allow 8000/tcp 5000/tcp 7681/tcp 2121/tcp 9200/tcp 7331/tcp 2100/tcp 4444/tcp 8080/tcp`
   - Windows: Defender Firewall -> Advanced Settings -> Inbound Rules -> New
     Rule -> Port -> enter `8000,5000,7681,2121,9200,7331,2100,4444,8080` -> Allow
   - macOS: System Settings -> Network -> Firewall -> Options -> allow
     incoming, or disable for the exercise (isolated network, low risk)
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

CTFd (`ctfd/ctfd:latest`) runs inside `docker-compose.yml` backed by MariaDB (`db`) and Redis (`cache`) with 8 Gunicorn workers so 45+ concurrent registrations and submissions stay fast. MariaDB stores its data on the host at `event/.data/mysql` by default (override with `CTFD_DB_DIR=/path/to/dir ./event.sh up`), ignored by git, preserved across `down`/`reset`, and removed only on `wipe`.

`ctfd-import/challenges.yml` is the single source of truth for all 18 challenges. `ctfd-import/import_ctfd.py` runs automatically during `./event.sh up` (or standalone via `python3 ctfd-import/import_ctfd.py <LAN_IP> http://localhost:8000`, requires `PyYAML`):

1. On first run, it prompts (hidden input) for your chosen CTFd `admin` password and initializes CTFd at `/setup`.
2. On subsequent runs, it prompts for that password to log in and re-syncs existing challenges from `challenges.yml` (description with the current `<SERVER_IP>`, points, category, flag, hint text/cost) without touching users or solves. Stale static flags are deleted so a rotated flag stops being accepted; extra hints are left in place (deleting a hint would refund players' unlocks) and a warning is printed.
3. Uploads all challenge attachments from `webapp/static/challenges/` and optionally lets you create a test `player` account (leave blank to skip).

## Browser CLI workspace (`:7681/shell/`)

Logged-in CTFd participants can open `http://<ip>:7681/shell/` for a browser terminal pre-loaded with `nmap`, `nc`, `curl`, `strings`, `file`, `exiftool`, `python3` (+ Pillow), and read-only challenge files in `/challenges`.

- Each CTFd account gets at most **one** locked-down container (`ctf-shell-<user_id>-<hex>`, non-root, read-only rootfs, `cap_drop=ALL`, `ttyd` locked behind a per-container random secret, 256 MB RAM, 0.5 CPU, 64 PIDs max, global cap 50) attached only to `ctf-lab-net` (`internal: true` — reaches `recon` and `webapp`, no LAN/internet egress and no access to MariaDB/Redis).
- **`ctf-lab-net` (`br-ctf-lab`, `10.10.10.0/24`) IP layout & isolation:**
  - `10.10.10.10` = `recon`, `10.10.10.11` = `webapp`, `10.10.10.12` = `shell-launcher`, `10.10.10.128/25` = student shells.
  - On Linux hosts, `enable_icc=false` plus the `CTF-LAB-ISOLATION` chain (hooked into `DOCKER-USER` during `./event.sh up`, prompting once for `sudo`) allows student shells to reach only `10.10.10.10` and `10.10.10.11:5000`, and allows `10.10.10.12` to reach student `:7681` — dropping all student↔student and student→launcher traffic. Rules match strictly `-i br-ctf-lab -o br-ctf-lab` (never affect LAN ports or `ufw`/`firewalld`) and are removed by `./event.sh down`.
- The LAN-facing `shell-launcher` runs non-root and read-only with **no** Docker socket mount and enforces same-origin `Origin` checks on WebSockets, `POST /shell/login`, and `POST /shell/stop`; only the internal-only `shell-spawner` (on `spawner-net`) touches `/var/run/docker.sock` and refuses any non-hardcoded container config.
- **Inline `/shell/login`:** Logging in from `:7681/shell/` authenticates against CTFd server-side and redirects straight back to `/shell/` (instead of CTFd's `/challenges`). Rate-limited to 10 attempts/60s per `(IP, username)` + 120/60s per IP, and blocked with `403` from `10.10.10.0/24`.
- Containers start on demand and are removed immediately on `exit`, closing the browser tab, or **Stop Terminal**; they are also reaped on CTFd sign-out, 15 minutes of inactivity, or 90 minutes max lifetime.

## Optional permanent Cloudflare Named Tunnel (8+ hours, fixed URLs)

If you want permanent HTTPS links that stay identical all day (no local `cloudflared` install needed — runs via `docker-compose.tunnel.yml`):

1. In Cloudflare Zero Trust -> **Networks** -> **Tunnels** -> **Create a tunnel** -> **Cloudflared**, copy the tunnel token (`eyJ...`).
2. Add **3 Public Hostnames** in this exact order (specific `/shell/*` path rule first):
   - `ctf.yourdomain.com` path `/shell/*` -> `http://shell-launcher:7681`
   - `ctf.yourdomain.com` (no path) -> `http://ctfd:8000`
   - `portal.yourdomain.com` (no path) -> `http://webapp:5000` *(disable Cloudflare WAF / Bot Fight Mode on `portal.yourdomain.com` so `ch8` SQLi & `ch9` XSS payloads aren't blocked)*.
3. Add these lines to `event/.env`:
   ```env
   CLOUDFLARE_TUNNEL_TOKEN=eyJ...
   CTFD_PUBLIC_URL=https://ctf.yourdomain.com
   PORTAL_PUBLIC_URL=https://portal.yourdomain.com
   ```
4. Rebuild `shell-launcher` once (`docker compose build shell-launcher`), then run `./event.sh up` as usual. `event.sh` auto-detects `CLOUDFLARE_TUNNEL_TOKEN`, starts `cloudflared` (`restart: unless-stopped`), enables `REVERSE_PROXY=true` / `TRUST_PROXY_HEADERS=1` (with `TRUSTED_PROXY_HOSTS=cloudflared`) so each student keeps their own rate-limit bucket, and rewrites challenge links in CTFd to your HTTPS URLs. Because `recon` runs inside `ctf-lab-net`, students scan `10.10.10.10` from the browser terminal without exposing raw TCP ports publicly.

> **Client-IP trust:** `shell-launcher` only believes `CF-Connecting-IP` / `X-Forwarded-For` when the TCP peer is one of `TRUSTED_PROXY_HOSTS` (compose service names, resolved via Docker DNS). A participant who hits the published `:7681` directly is rate-limited by their real address no matter which headers they send. CTFd's own `REVERSE_PROXY=true` has no such check, so its built-in `/login` limiter can still be dodged by a LAN user who sends a forged `X-Forwarded-For` straight to `:8000`; brute-force protection for the shell login lives in the launcher.

### No domain? Zero-account Quick Tunnel

If you don't own a domain or Cloudflare account, run:

```bash
cd event
docker compose build shell-launcher
./event.sh quick-tunnel
```

This starts `nginx:alpine` (the launcher's `TRUSTED_PROXY_HOSTS=tunnel-proxy`; combining CTFd `/` and shell `/shell/` onto one `trycloudflare.com` link so cookies work) plus a second `trycloudflare.com` link for the web portal (`:5000`), and automatically rewrites all challenge links in CTFd. Keep the host laptop awake (sleep disabled) — quick-tunnel URLs stay valid as long as the tunnel containers keep running, and if one ever restarts you can re-run `./event.sh quick-tunnel` to refresh CTFd links in seconds without losing scores.

## Service hardening

- **`recon`:** Non-root (`USER recon`), `read_only`, `cap_drop=ALL`, `no-new-privileges`, `256m` RAM / `1024` PIDs limit, and `MAX_ACTIVE_PER_PORT = 128` concurrent connections per port (excess connections close immediately to prevent scan/flood exhaustion).
- **`webapp`:** Non-root (`USER app`), `read_only` (Gunicorn `--worker-tmp-dir /dev/shm`), `cap_drop=ALL`, `no-new-privileges`, `512m` RAM / `256` PIDs limit, `PRAGMA query_only = ON`, and a SQLite progress handler (`200 × 1000` VM steps) aborting runaway `ch8` SQLi queries.

## Changelog (`test` branch)

- **45+ CTFd stack & disk DB:** Bundled `ctfd`, `mariadb:10.11` (`event/.data/mysql` / `CTFD_DB_DIR`), and `redis:7-alpine`, with idempotent `import_ctfd.py` setup/sync.
- **Browser CLI & inline login:** Added `shell-launcher` + internal `shell-spawner` + `ctf-student-shell`; fixed CTFd `302` `AUTH_ERROR` and `DummyCookieJar()` login loop; added `/shell/login` so auth returns straight to `/shell/`.
- **Static recon target IP & clue cleanup:** Pinned `recon` to `10.10.10.10`, removed `recon` hostname mentions and leaked `nmap`/`nc` spoilers from `challenges.yml` and the workspace MOTD.
- **Student isolation & anti-DoS hardening:** Added `br-ctf-lab` `enable_icc=false` + `CTF-LAB-ISOLATION` firewall rules, `recon` per-port connection cap, `webapp` SQLite query budget, non-root/read-only container hardening, and `/shell/login` rate limiting.

## Pre-event testing checklist

- [ ] While online, run `./event.sh prepare` to cache all container images (including `ctf-student-shell`).
- [ ] `./event.sh up` passes `selftest.py`, prompts for your CTFd password, and imports all 18 challenges.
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
├── selftest.py                 # automated check of all 18 flags + CTFd
├── docker-compose.yml          # recon + webapp + ctfd + mariadb + redis + shell-launcher/spawner
├── recon/                      # Round 1 target (6 TCP ports, stdlib only)
├── webapp/                     # Round 2 Flask+Gunicorn app + stego files
├── stego/                      # Round 3 file generator + decode tools
├── shell/                      # Browser CLI workspace, unprivileged launcher, internal spawner
├── ctfd-import/
│   ├── challenges.yml          # participant-facing text: descriptions + hints
│   └── import_ctfd.py          # interactive CTFd setup + challenge importer
├── ANSWERS.md                  # organizer-only: solve steps + flags
└── README.md                   # this file
```
