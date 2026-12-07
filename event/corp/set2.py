"""
Operations Set 2 ("Nightingale") file generator. Called by generate_corp.py.

Writes, deterministically:
  intranet/admin_files/ops_gateway.log       Op3 S1  find the intruder (count 401s)
  intranet/admin_files/ops_vault_export.txt  Op3 S2  unsalted MD5 hashes
  fileshare/files/ops_password_policy.txt    Op3 S2  the approved password list
  ops/rootfs/...                             files copied into the ops server
  ops/build/setup.sh, ops/build/memo.txt     run once while the image builds
                                             (git history + the briefcase zip)

The ops server is one shared, read-only SSH box. Players all log in as the
same service account and can only read, so nobody can spoil it for anyone.
"""
import datetime
import hashlib
import os
import random
import shutil

BASE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(BASE, "fileshare", "files")
ADMIN_FILES = os.path.join(BASE, "intranet", "admin_files")
OPS = os.path.join(BASE, "ops")
ROOTFS = os.path.join(OPS, "rootfs")
BUILD = os.path.join(OPS, "build")

# ---- Set 2 secrets and stage flags (must match ctfd-import/operations.yml) --
FLAG_OPS_LOG = "flag{n1ghtj4r_l3ft_tr4cks}"       # Op3 S1, intruder's session tag
NIGHTJAR_USER = "nightjar"                         # the account the intruder took
NIGHTJAR_PW = "biryani99"                          # Op3 S2, flag{<password>}
FLAG_GIT = "flag{g1t_h1st0ry_k33ps_s3cr3ts}"       # Op3 S3, deleted secrets.env
PORTAL_PORT = 10090
PORTAL_USER = "nightjar"
PORTAL_PW = "Quiet-Wings-2026"
FLAG_PERMS = "flag{w0rld_r34d4bl3_00ps}"           # Op4 S2, the readable key note
ASSET = "OPS-0419"
BRIEFCASE_PW = "nightingale0419"                   # project name + asset digits
FLAG_MEMO = "flag{n0_g4dg3t_ju5t_y0u}"             # Op4 S3, inside the memo
OPS_PORT = 10022

INTRUDER_IP = "198.51.100.66"
LOG_DAY = datetime.date(2026, 12, 5)

TAG_WORDS = [
    "kettle", "lanyard", "toner", "biscuit", "stapler", "cubicle", "router", "rack",
    "cable", "uptime", "backup", "cron", "patch", "ticket", "coffee", "badge",
]
ANALYSTS = [
    ("arjun.menon", "10.20.0.11"), ("ravi.ops", "10.20.0.14"),
    ("bhavana.ops", "10.20.0.17"), ("sanjay.thampi", "10.20.0.23"),
]
DEPLOY_BOT_IP = "10.20.0.5"
UA_BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
UA_BOT = "tinkercorp-deploybot/2.3"
UA_SCRIPT = "python-requests/2.31.0"
GATEWAY = "http://ops-gateway.tinkercorp.lab"


def _ops_gateway_log():
    """Same format as The Logbook prerequisite: who, when, what, result, tag."""
    rng = random.Random(9011)
    entries = []
    used = set()

    def tag():
        while True:
            t = "flag{%s_%s_%02d}" % (rng.choice(TAG_WORDS), rng.choice(TAG_WORDS), rng.randint(10, 99))
            if t not in used and t != FLAG_OPS_LOG:
                used.add(t)
                return t

    def log(when, ip, user, method, path, status, ua, session="-"):
        size = 0 if status == 302 else (512 if status == 401 else rng.randint(300, 6000))
        stamp = when.strftime("%d/%b/%Y:%H:%M:%S") + " +0530"
        entries.append((when, len(entries),
                        f'{ip} - {user} [{stamp}] "{method} {path} HTTP/1.1" {status} {size} '
                        f'"{GATEWAY}/login" "{ua}" session={session}'))

    day = datetime.datetime.combine(LOG_DAY, datetime.time())

    # The deploy bot logs in as nightjar every hour, from inside, first try.
    for hour in range(24):
        t = day + datetime.timedelta(hours=hour, minutes=2, seconds=rng.randint(0, 40))
        log(t, DEPLOY_BOT_IP, NIGHTJAR_USER, "POST", "/login", 302, UA_BOT, tag())
        log(t + datetime.timedelta(seconds=3), DEPLOY_BOT_IP, NIGHTJAR_USER, "POST", "/deploy/run", 200, UA_BOT)
        log(t + datetime.timedelta(seconds=40), DEPLOY_BOT_IP, NIGHTJAR_USER, "GET", "/logout", 302, UA_BOT)

    # Analysts: office hours, the odd typo (one 401), then in.
    pages = ["/console", "/jobs", "/deploy/status", "/servers", "/alerts", "/jobs?state=failed"]
    for user, ip in ANALYSTS:
        for start_h in (9, 14):
            t = day + datetime.timedelta(hours=start_h, minutes=rng.randint(0, 50), seconds=rng.randint(0, 59))
            if rng.random() < 0.4:
                log(t, ip, user, "POST", "/login", 401, UA_BROWSER)
                t += datetime.timedelta(seconds=rng.randint(4, 15))
            log(t, ip, user, "POST", "/login", 302, UA_BROWSER, tag())
            for _ in range(rng.randint(6, 12)):
                t += datetime.timedelta(seconds=rng.randint(20, 400))
                log(t, ip, user, "GET", rng.choice(pages), 200, UA_BROWSER)
            log(t + datetime.timedelta(minutes=2), ip, user, "GET", "/logout", 302, UA_BROWSER)

    # The second visitor: outside address, 03:4x, many wrong passwords, then in.
    t = day + datetime.timedelta(hours=3, minutes=41, seconds=7)
    for _ in range(11):
        log(t, INTRUDER_IP, NIGHTJAR_USER, "POST", "/login", 401, UA_SCRIPT)
        t += datetime.timedelta(seconds=rng.randint(1, 3))
    log(t, INTRUDER_IP, NIGHTJAR_USER, "POST", "/login", 302, UA_SCRIPT, FLAG_OPS_LOG)
    for path in ("/console", "/servers", "/servers/ops-01/ssh", "/vault/export"):
        t += datetime.timedelta(seconds=rng.randint(5, 30))
        log(t, INTRUDER_IP, NIGHTJAR_USER, "GET", path, 200, UA_SCRIPT)
    log(t + datetime.timedelta(seconds=20), INTRUDER_IP, NIGHTJAR_USER, "GET", "/logout", 302, UA_SCRIPT)

    entries.sort()
    return "\n".join(line for _, _, line in entries)


APPROVED_WORDS = [
    "kettle", "lantern", "pepper", "mango", "tamarind", "coconut", "monsoon", "harbour",
    "jasmine", "banyan", "parrot", "otter", "falcon", "meadow", "pebble", "copper",
    "velvet", "saffron", "cashew", "cardamom", "lotus", "temple", "river", "boatman",
    "sunrise", "teacup", "puzzle", "rocket", "biryani", "pickle", "papaya", "jackfruit",
    "cobalt", "thunder", "quartz", "willow", "comet", "anchor", "kayak", "lagoon",
]


def _approved_list():
    rng = random.Random(9022)
    out = set()
    while len(out) < 160:
        out.add(f"{rng.choice(APPROVED_WORDS)}{rng.randint(10, 99)}")
    out.discard(NIGHTJAR_PW)
    items = sorted(out)
    rng.shuffle(items)
    items.insert(117, NIGHTJAR_PW)
    return items


def _md5(text):
    return hashlib.md5(text.encode()).hexdigest()


def make_set2(write):
    for d in (ADMIN_FILES, BUILD):
        os.makedirs(d, exist_ok=True)
    if os.path.isdir(ROOTFS):
        shutil.rmtree(ROOTFS)  # rebuilt from scratch every run

    # -- Op3 S1: the ops gateway log (admin-only download on the intranet)
    write(os.path.join(ADMIN_FILES, "ops_gateway.log"), _ops_gateway_log())

    # -- Op3 S2: hash export (admin-only) + approved list (file share)
    write(os.path.join(ADMIN_FILES, "ops_vault_export.txt"), f"""\
TinkerCorp Ops Gateway - account export
Exported by: arjun.menon (IT)
Format: username:md5(password)
Salt: none. (Ticket #4502 "add salt" - status: later.)

Staff accounts have their own strong passwords. The service account is
reset by script, so its password is always taken from the approved list
on the corporate file share (ops_password_policy.txt).

arjun.menon:{_md5("Kx9!wq-Tz7#Lm2")}
ravi.ops:{_md5("r4vi-Ops-Tiger-88!")}
bhavana.ops:{_md5("Bh@vana-nightowl-61")}
sanjay.thampi:{_md5("Thampi.Logistics.2026!")}
{NIGHTJAR_USER}:{_md5(NIGHTJAR_PW)}
""")
    words = "\n".join(_approved_list())
    write(os.path.join(FILES, "ops_password_policy.txt"), f"""\
TinkerCorp IT - Service Account Password Policy (v3)

Service accounts (bots, deploy jobs) must use a password from the
approved list below, so any IT staff member can reset them quickly.

Do not use these for personal accounts. Do not put this file on the
shared drive. (This file is on the shared drive.)

--- approved list ---
{words}
""")

    # -- The ops server's own files (copied into the image as-is)
    def put(rel, text):
        write(os.path.join(ROOTFS, rel), text)

    put("etc/motd", f"""
  TinkerCorp Operations Server   ::   asset {ASSET}
  Authorised staff only. All sessions are recorded.
  (They are not. The recorder is on the same shelf as the loading dock camera.)
  This server is read-only: look, don't touch.
""")

    put(f"home/{NIGHTJAR_USER}/notes.txt", """\
nightjar - deploy bot account

This account belongs to the deploy bot. Humans: please do not log in as
me. If you are reading this as a human, you are logged in as me.

The deploy scripts live in ~/nightingale-deploy.
-- Arjun (IT)
""")

    put(f"home/{NIGHTJAR_USER}/.bash_history", """\
whoami
ls
cat notes.txt
ls -la
cd nightingale-deploy
ls
cat README.md
git log --oneline
git log -p | less
cd ..
ls /srv
ls /srv/nightingale
unzip /srv/nightingale/briefcase.zip
unzip /srv/nightingale/briefcase.zip
unzip /srv/nightingale/briefcase.zip
exit
""")

    put("srv/nightingale/README.txt", """\
PROJECT NIGHTINGALE - storage

briefcase.zip   the Nightingale memo. Password protected.
keys/           one note per keyholder explaining the briefcase password.
                Each note is private to its keyholder (chmod 600).
""")

    private = """\
{owner}'s briefcase note.

Nothing to see here: this file is private (chmod 600), so you should not
be able to read it at all.
"""
    for owner in ("director", "arjun.menon", "lila.fenwick"):
        put(f"srv/nightingale/keys/{owner}.key", private.format(owner=owner))

    put("srv/nightingale/keys/gopal.raman.key", f"""\
Gopal's briefcase note (do NOT share)

I always forget the briefcase password, so this is how it is built:
  1. the project's name, all lowercase
  2. then the ops server's asset number, digits only
     (it is on the banner you see when you log in)
  no spaces, no dashes. Format: projectname1234

Audit stamp: {FLAG_PERMS}

PS from IT: Gopal, please chmod 600 this file like everyone else.
PPS from Gopal: what is chmod
""")

    # -- Build-time inputs: the memo (zipped, then deleted) and setup script
    write(os.path.join(BUILD, "memo.txt"), f"""\
TINKERCORP - EYES ONLY
Subject: Project Nightingale

If you are reading this, you came through the side door, the helpdesk,
the gateway log, the vault, the git history, the portal and the key
cabinet. Good.

Nightingale is not a product. It never was. There is no gadget, no
launch date and no customer. Nightingale is a listening post. It
watches for people curious enough to keep going when nobody tells
them to.

You were watched the whole way. You did well.

One thing left to do: put your fragments together.

Proof you were here: {FLAG_MEMO}
""")

    write(os.path.join(BUILD, "setup.sh"), f"""\
#!/bin/sh
# Runs once inside the ops server image build (see ops/Dockerfile).
# Generated by corp/generate_corp.py - edit there, not here.
set -eu

# The one login: the deploy bot's service account. Home is owned by root
# and the whole container runs read-only, so players can only look.
useradd --home-dir /home/{NIGHTJAR_USER} --shell /bin/bash --no-create-home {NIGHTJAR_USER}
echo '{NIGHTJAR_USER}:{NIGHTJAR_PW}' | chpasswd

# Git history: secrets.env was committed, then "deleted".
export GIT_AUTHOR_NAME="Arjun Menon" GIT_AUTHOR_EMAIL="arjun.menon@tinkercorp.lab"
export GIT_COMMITTER_NAME="Arjun Menon" GIT_COMMITTER_EMAIL="arjun.menon@tinkercorp.lab"
repo=/home/{NIGHTJAR_USER}/nightingale-deploy
mkdir -p "$repo" && cd "$repo"
git init -q -b main
commit() {{ GIT_AUTHOR_DATE="$1" GIT_COMMITTER_DATE="$1" git commit -q -m "$2"; }}

cat > README.md <<'EOT'
# nightingale-deploy

Deploy scripts for the Nightingale portal. Run `./deploy.sh` as nightjar.
EOT
cat > deploy.sh <<'EOT'
#!/bin/sh
# Pushes the latest Nightingale portal build. Reads settings from secrets.env.
echo "deploying nightingale portal..."
EOT
git add -A && commit "2026-11-02T10:14:00+05:30" "Initial deploy scripts"

cat > secrets.env <<'EOT'
# Nightingale portal - deploy settings
PORTAL_URL=http://<this same host>:{PORTAL_PORT}/
PORTAL_USER={PORTAL_USER}
PORTAL_PASS={PORTAL_PW}
DEPLOY_TOKEN={FLAG_GIT}
EOT
git add -A && commit "2026-11-03T16:40:00+05:30" "Add portal settings for deploy"

git rm -q secrets.env
commit "2026-11-03T16:52:00+05:30" "Remove secrets.env (oops, should not be in git)"

cat >> README.md <<'EOT'

Settings are no longer kept in this repo. Ask IT.
EOT
git add -A && commit "2026-11-04T09:05:00+05:30" "README: settings moved out of the repo"

# The briefcase: classic zip encryption, then the plain memo is removed.
cd /srv/nightingale
zip -q -j -P '{BRIEFCASE_PW}' briefcase.zip /build/memo.txt

# Ownership and permissions. Everything belongs to root; nightjar reads.
chown -R root:root /home/{NIGHTJAR_USER} /srv/nightingale
chmod -R a+rX,go-w /home/{NIGHTJAR_USER} /srv/nightingale
chmod 600 /srv/nightingale/keys/*.key
chmod 644 /srv/nightingale/keys/gopal.raman.key   # the mistake
""")
    print("wrote Set 2 files (admin_files, ops/rootfs, ops/build)")
