# TinkerHub CTF — Security Study Jam

A beginner-friendly capture-the-flag event, built and run for a college
security study jam aimed at students with **no prior security experience**.

It is deliberately *not* competitive — no leaderboard pressure. The design
goal is that participants work challenges out for themselves through a tiered
hint system rather than asking an organiser for the answer. Every challenge
ships with two to three progressive hints: a conceptual nudge, then a pointer
to the right tool or technique, then a near-solution.

## Layout

| Path | What it is |
|---|---|
| [`demo/`](demo) | A 4-challenge working slice, built to pitch the concept to the club |
| [`event/`](event) | The full 23-challenge one-day event |
| `message.txt` | The original design brief the full build was scoped from |

### `demo/` — the pitch

One recon, two web exploitation, and one steganography challenge — built
first, end-to-end and genuinely working, to show the club the concept and the
hint-driven philosophy before committing to building the whole event. Ships
with a live demo script for presenting it.

```bash
cd demo && ./demo.sh up
```

### `event/` — the full event

24 challenges across network recon (4), web exploitation (10), steganography (5),
cryptography (2), and forensics (3), plus Operations Set 1 & Set 2 (`corp/*`),
bundled with a 45+ participant CTFd scoreboard (`:8000`), Operations board (`:8001`),
web portal (`:5000`), and an isolated per-user browser CLI workspace (`:7681/shell/`).
Participant-facing descriptions, point values, flags and tiered hints live in
`event/ctfd-import/challenges.yml`; organiser solve-steps are in
`event/ANSWERS.md`.

```bash
cd event && ./event.sh prepare   # once online: pull CTFd/DB/Redis + build images
cd event && ./event.sh up        # offline-safe: start stack, test, sync CTFd
```

Per-round setup, firewall rules for the lab network, and the pre-event
testing checklist are in [`event/README.md`](event/README.md).

## Design constraints

These shaped almost every technical decision in the repo:

- **Fully offline at runtime.** The event runs on an isolated lab network
  with no internet access, so nothing may depend on a CDN or an external API.
- **One command to stand up.** `./event.sh up` builds, starts, tests, and
  prints the LAN IP and ports to hand to participants — auto-detected from
  the host's network route, not `localhost`.
- **Self-testing.** Automated startup self-tests (`event/selftest.py`)
  validate all 24 prerequisite flags, Operations Set 1 & Set 2 targets, CTFd
  reachability, the Operations board (`:8001`), and the browser shell launcher
  before printing ready — nobody wants to find a broken challenge with a room
  full of people waiting.
- **Resettable.** `./event.sh reset` restarts `recon`, `webapp`, and `corp/*`
  back to a clean state while preserving CTFd accounts and scores in
  `event/.data/mysql`; `./event.sh wipe` clears everything for a fresh run.
- **Scoped vulnerabilities.** The web app is vulnerable only in the ways the
  challenges require: no unintended extra bugs, and no hardening that would
  block an intended solution.

## Delivery

Challenges are served through a bundled [CTFd](https://docs.ctfd.io/) + MariaDB +
Redis stack in `event/docker-compose.yml`. `event/ctfd-import/challenges.yml` is
the single source of truth (title, category, description, points, flag, hints
and hint costs), and `event/ctfd-import/import_ctfd.py` automatically imports or
updates all 18 challenges (substituting `<SERVER_IP>` and attaching stego
files) during `./event.sh up`.

## What's new on `test`

- **Bundled 45+ CTFd stack + disk DB:** Runs CTFd (8 Gunicorn workers), Redis,
  and MariaDB persisted on disk at `event/.data/mysql` (override via
  `CTFD_DB_DIR`), with automatic challenge import/sync.
- **Isolated browser CLI (`:7681/shell/`):** Gives each logged-in participant a
  locked-down container (`nmap`, `nc`, `curl`, `exiftool`, `strings`, `file`,
  `python3`, `/challenges`) via an internal-only `shell-spawner` (only service
  touching `/var/run/docker.sock`) and inline `/shell/login` returning straight
  to `/shell/`.
- **Static recon target IP (`10.10.10.10`):** Round 1 descriptions, terminal
  header, and workspace MOTD use `10.10.10.10` with leaked `nmap`/`nc` clues
  removed so paid hints stay meaningful.
- **Student isolation & hardening:** `br-ctf-lab` (`enable_icc=false` +
  `CTF-LAB-ISOLATION` `iptables` chain) blocks student-to-student scanning/pinging;
  `recon` caps at 128 connections/port, `webapp` aborts runaway `ch8` SQLite
  queries, both run non-root/read-only/resource-capped, and `/shell/login`
  rate-limits at 10 attempts/60s per `(IP, username)` and 120/60s per IP.

## Spoiler warning

`ANSWERS.md` and `HINTS.md` in each directory are organiser references and
contain full solutions. If you came here to play rather than to run this,
stop reading now.
