"""
TinkerHub CTF - LANTERN prerequisite challenge files.

Regenerates every downloadable file for the spy-story prerequisite
challenges, deterministically, straight into webapp/static/challenges/.
Organizer-only script - not shown to participants. Python standard library
only, plus the `git` command for Loose Lips.

    python3 spy/generate_all.py

Files written:
  intercepted_transmission.txt   - The Agent's Cipher (ROT13, then Base64)
  tinkercorp_access.log          - The Logbook (~2,000-line web access log)
  vault_dump.txt, wordlist.txt,
  hash_starter.py                - Crack the Hash (unsalted MD5 + wordlist)
  badge_service_repo.zip         - Loose Lips (git repo, secret in history)
  locked_briefcase.zip,
  desk_note.txt                  - Locked Briefcase (ZipCrypto zip + clue)

All names, people, companies and IP addresses are fictional. External IPs
come from the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), so they can never belong to a real host.
"""
import base64
import codecs
import datetime
import hashlib
import io
import os
import random
import shutil
import struct
import subprocess
import tempfile
import textwrap
import zipfile
import zlib

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "webapp", "static", "challenges")

FLAG_CIPHER = "flag{tw0_l4y3rs_0f_d1sgu1s3}"
FLAG_LOGBOOK = "flag{3am_l0g1ns_4r3_n3v3r_g00d}"
HASH_PASSWORD = "stapl3rsaurus"
FLAG_HASH = "flag{" + HASH_PASSWORD + "}"
FLAG_LOOSE_LIPS = "flag{g1t_n3v3r_f0rg3ts}"
FLAG_BRIEFCASE = "flag{d00r_numb3r_1s_n0t_4_p4ssw0rd}"
BRIEFCASE_PASSWORD = "gherkin417"

# Fixed timestamp for files inside zips, so regenerating gives identical bytes.
ZIP_TIME = (2026, 11, 14, 9, 0, 0)


def out_path(name):
    return os.path.join(OUT_DIR, name)


def write_text(name, text):
    with open(out_path(name), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"wrote {os.path.normpath(out_path(name))}")


def write_bytes(name, data):
    with open(out_path(name), "wb") as f:
        f.write(data)
    print(f"wrote {os.path.normpath(out_path(name))}")


# --- 1. The Agent's Cipher ----------------------------------------------------

# Fennel's message. Encoded as: ROT13 first, then Base64 (so players must undo
# Base64 first, then ROT13).
TRANSMISSION = f"""\
Heron, this is Fennel.

TinkerCorp moves its backup drives every Thursday at 02:00 through the
loading dock. The night guard spends that hour losing at chess to the
vending machine. The vending machine is winning.

Proof this channel is clean: {FLAG_CIPHER}

Burn after reading. Actually, don't. The smoke alarm is the only thing in
this building that works.

- F
"""


def encode_transmission(message):
    rotated = codecs.encode(message, "rot13")
    packed = base64.b64encode(rotated.encode()).decode()
    return "\n".join(textwrap.wrap(packed, 64)) + "\n"


def make_cipher_challenge():
    with open(out_path("intercepted_transmission.txt"), "w", encoding="ascii", newline="\n") as f:
        f.write(encode_transmission(TRANSMISSION))
    print(f"wrote {os.path.normpath(out_path('intercepted_transmission.txt'))}")


# --- 2. The Logbook -----------------------------------------------------------
# One day of TinkerCorp portal traffic. Every successful login (302 on
# POST /login) gets a flag-shaped "session tag", so `grep flag{` alone gives
# ~50 candidates, the first of them a night-shift guard's. Only the
# intruder's tag is the real flag. The intruder:
# external IP, 03:12, eight 401s then a 302, for the Head of Security's
# account, from a script.

LOG_DAY = datetime.datetime(2026, 11, 14)
INTRUDER_IP = "203.0.113.77"
INTRUDER_USER = "k.mercer"

FIRST_NAMES = [
    "anya", "bilal", "chitra", "dev", "esha", "farid", "gauri", "hari", "isla", "jomon",
    "kavya", "leon", "meera", "nikhil", "olga", "pranav", "rhea", "sanjay", "tara", "uday",
    "vani", "wes", "yamini", "zubin", "arjun", "bina", "cyril", "diya", "elan", "fiona",
    "gokul", "hema", "irfan", "janaki", "kiran", "lina", "manu",
]
SURNAMES = [
    "alder", "bose", "castell", "dsouza", "edathil", "fenwick", "gopal", "hollis", "iyer",
    "joseph", "kurian", "lowry", "menon", "nair", "oduya", "pillai", "quint", "raman",
    "sethi", "thampi", "underwood", "varma", "whitlow", "xavier", "yohannan", "zachariah",
]
TAG_WORDS = [
    "coffee", "lobby", "stapler", "printer", "badge", "monday", "lanyard", "elevator",
    "memo", "cubicle", "kettle", "biscuit", "toner", "parking", "meeting", "spreadsheet",
    "whiteboard", "plant", "fax", "intern",
]
STAFF_PAGES = [
    ("/dashboard", 200), ("/tickets", 200), ("/tickets/new", 200), ("/api/notifications", 200),
    ("/calendar", 200), ("/directory", 200), ("/docs/handbook", 200), ("/timesheet", 200),
    ("/static/css/portal.css", 200), ("/static/js/portal.js", 200), ("/static/img/logo.png", 200),
    ("/api/notifications", 304), ("/tickets/search?q=printer", 200), ("/favicon.ico", 404),
]
PUBLIC_PAGES = ["/", "/about", "/careers", "/products/bluetooth-stapler", "/contact", "/static/css/site.css"]
BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
]
PORTAL = "http://portal.tinkercorp.lab"


def make_logbook_challenge():
    rng = random.Random(4417)
    entries = []  # (datetime, sort_key, line)

    def log(when, ip, user, method, path, status, ua, referer="-", tag="-"):
        size = 0 if status in (302, 304) else rng.randint(180, 9000)
        if status == 401:
            size = 512
        stamp = when.strftime("%d/%b/%Y:%H:%M:%S") + " +0530"
        line = (f'{ip} - {user} [{stamp}] "{method} {path} HTTP/1.1" {status} {size} '
                f'"{referer}" "{ua}" session={tag}')
        entries.append((when, len(entries), line))

    used_tags = set()

    def session_tag():
        while True:
            tag = "flag{%s_%s_%02d}" % (rng.choice(TAG_WORDS), rng.choice(TAG_WORDS), rng.randint(0, 99))
            if tag not in used_tags and tag != FLAG_LOGBOOK:
                used_tags.add(tag)
                return tag

    def at(hour, minute, second=0):
        return LOG_DAY + datetime.timedelta(hours=hour, minutes=minute, seconds=second)

    def login(when, ip, user, ua, failures=0):
        log(when, ip, "-", "GET", "/login", 200, ua)
        when += datetime.timedelta(seconds=rng.randint(4, 12))
        for _ in range(failures):
            log(when, ip, user, "POST", "/login", 401, ua, f"{PORTAL}/login")
            when += datetime.timedelta(seconds=rng.randint(6, 25))
        log(when, ip, user, "POST", "/login", 302, ua, f"{PORTAL}/login", session_tag())
        return when

    def browse(when, end, ip, user, ua):
        while when < end:
            when += datetime.timedelta(seconds=rng.randint(60, 1440))
            path, status = rng.choice(STAFF_PAGES)
            log(when, ip, user, "GET", path, status, ua, f"{PORTAL}/dashboard")

    # Staff. Everyone has a home desk IP on 10.20.x.x.
    staff = []
    names = set()
    while len(staff) < 36:
        user = f"{rng.choice(FIRST_NAMES)[0]}.{rng.choice(SURNAMES)}"
        if user in names or user == INTRUDER_USER:
            continue
        names.add(user)
        staff.append((user, f"10.20.{rng.randint(1, 4)}.{rng.randint(10, 250)}", rng.choice(BROWSERS)))
    staff.append((INTRUDER_USER, "10.20.1.9", BROWSERS[0]))  # the real k.mercer, at her desk
    forgetful = staff[5][0]   # forgets the password after the weekend: 4 failures at 10:0x
    night_owl = staff[11][0]  # logs in once at 23:41, no failures: late, but not suspicious
    night_shift = staff[17][0]  # night guard: office PC, clean logins at 00:2x and 02:0x

    for user, ip, ua in staff:
        if user == night_shift:
            for hour, minute, end in ((0, 20, (1, 30)), (2, 5, (2, 50))):
                start = login(at(hour, minute + rng.randint(0, 9), rng.randint(0, 59)), ip, user, ua)
                browse(start, at(*end), ip, user, ua)
            continue
        if user == night_owl:
            start = at(23, 41, rng.randint(0, 59))
            start = login(start, ip, user, ua)
            browse(start, at(23, 55), ip, user, ua)
            continue
        if user == forgetful:
            start = login(at(10, rng.randint(0, 8), rng.randint(0, 59)), ip, user, ua, failures=4)
        else:
            start = at(8, 30) + datetime.timedelta(seconds=rng.randint(0, 2 * 3600))
            start = login(start, ip, user, ua, failures=1 if rng.random() < 0.15 else 0)
        lunch = at(13, 0) + datetime.timedelta(seconds=rng.randint(0, 3600))
        leave = at(17, 30) + datetime.timedelta(seconds=rng.randint(0, 2 * 3600))
        if rng.random() < 0.45:  # session timed out over lunch: second login
            browse(start, lunch, ip, user, ua)
            after = login(lunch + datetime.timedelta(minutes=rng.randint(20, 50)), ip, user, ua)
            browse(after, leave, ip, user, ua)
        else:
            browse(start, leave, ip, user, ua)
        log(leave + datetime.timedelta(minutes=5), ip, user, "GET", "/logout", 302, ua, f"{PORTAL}/dashboard")

    # Uptime monitor: all day and night, every 10 minutes.
    for minute in range(0, 24 * 60, 10):
        log(LOG_DAY + datetime.timedelta(minutes=minute, seconds=3), "10.20.0.5", "-", "GET", "/health", 200,
            "TinkerCorp-Uptime/1.4")

    # Public website visitors and a search crawler (some of it at night).
    for _ in range(22):
        ip = f"198.51.100.{rng.randint(2, 254)}"
        ua = rng.choice(BROWSERS)
        when = at(rng.randint(7, 21), rng.randint(0, 59), rng.randint(0, 59))
        for _ in range(rng.randint(2, 5)):
            log(when, ip, "-", "GET", rng.choice(PUBLIC_PAGES), 200, ua)
            when += datetime.timedelta(seconds=rng.randint(5, 120))
    for hour in (1, 2, 4, 15):
        when = at(hour, rng.randint(0, 59), rng.randint(0, 59))
        for path in ["/robots.txt", "/", "/about", "/careers", "/products/bluetooth-stapler"]:
            log(when, "192.0.2.44", "-", "GET", path, 200, "ExampleSearchBot/2.1 (+http://search.example/bot)")
            when += datetime.timedelta(seconds=rng.randint(2, 9))

    # The intruder: 03:12, external IP, a script, eight wrong passwords, then in.
    script_ua = "python-requests/2.31.0"
    when = at(3, 12, 5)
    log(when, INTRUDER_IP, "-", "GET", "/login", 200, script_ua)
    for _ in range(8):
        when += datetime.timedelta(seconds=rng.randint(9, 16))
        log(when, INTRUDER_IP, INTRUDER_USER, "POST", "/login", 401, script_ua, f"{PORTAL}/login")
    when += datetime.timedelta(seconds=11)
    log(when, INTRUDER_IP, INTRUDER_USER, "POST", "/login", 302, script_ua, f"{PORTAL}/login", FLAG_LOGBOOK)
    for path in ["/dashboard", "/admin/door-controls", "/admin/door-controls/export?format=csv", "/logout"]:
        when += datetime.timedelta(seconds=rng.randint(3, 20))
        log(when, INTRUDER_IP, INTRUDER_USER, "GET", path, 302 if path == "/logout" else 200, script_ua,
            f"{PORTAL}/dashboard")

    entries.sort()
    write_text("tinkercorp_access.log", "\n".join(line for _, _, line in entries) + "\n")


# --- 3. Crack the Hash --------------------------------------------------------
# A leaked password table with one unsalted MD5 hash, and ~200 made-up words
# that TinkerCorp staff like to use as passwords. The answer is in the list.

SYLLABLES = ["zan", "thro", "pib", "wex", "mor", "glo", "quil", "brin", "tov", "sna", "ri", "dax",
             "fen", "lu", "kor", "vim", "plo", "sha", "nur", "gub", "tel", "yam", "cro", "bek"]
ENDINGS = ["", "", "", "1", "7", "99", "2026", "!", "123"]


def make_hash_challenge():
    rng = random.Random(2026)
    words = set()
    while len(words) < 199:
        word = "".join(rng.choice(SYLLABLES) for _ in range(rng.randint(2, 4))) + rng.choice(ENDINGS)
        if rng.random() < 0.15:
            word = word.replace("o", "0").replace("e", "3")
        words.add(word)
    words.discard(HASH_PASSWORD)
    wordlist = sorted(words)
    rng.shuffle(wordlist)
    wordlist.insert(137, HASH_PASSWORD)
    write_text("wordlist.txt", "\n".join(wordlist) + "\n")

    target = hashlib.md5(HASH_PASSWORD.encode()).hexdigest()
    write_text("vault_dump.txt", f"""\
TinkerCorp staff vault - partial export (recovered by Fennel)
Storage: MD5, no salt
------------------------------------------------------------
username      password_md5
o.brandt      {target}
------------------------------------------------------------
Fennel's note: Otto from IT picks his passwords from a list of
"fun words" pinned above his desk. I copied the list: wordlist.txt
""")

    write_text("hash_starter.py", f"""\
# Crack the Hash starter script. Plain Python 3, nothing to install.
# Put it in the same folder as wordlist.txt, fill in the blank, then run:
#   python3 hash_starter.py
import hashlib

TARGET = "{target}"  # o.brandt's hash from vault_dump.txt

with open("wordlist.txt", encoding="utf-8") as f:
    for line in f:
        word = line.strip()
        guess = hashlib.md5(____).hexdigest()  # TODO: MD5 needs bytes, not text
        if guess == TARGET:
            print("Password found:", word)
            break
    else:
        print("No match. Check the blank and try again.")
""")


# --- 4. Loose Lips ------------------------------------------------------------
# A small git repo where a developer committed secrets.env and deleted it in a
# later commit. The working tree is clean; the flag is only in history. Git
# objects are zlib-compressed, so `strings`/`grep` on the files cannot find it.

REPO_NAME = "badge-service"
MARTA = ("Marta Quill", "marta.quill@tinkercorp.lab")
OTTO = ("Otto Brandt", "otto.brandt@tinkercorp.lab")

BADGE_PY_V1 = '''\
"""TinkerCorp badge service: checks whether a badge may open a door."""

ALLOWED = {"lobby", "canteen", "floor-2"}


def can_open(badge, door):
    return door in ALLOWED or door in badge.get("extra_doors", [])
'''

BADGE_PY_V2 = BADGE_PY_V1 + '''

def is_expired(badge, today):
    """Badges expire at midnight on their expiry date."""
    return today > badge["expires"]
'''

REPO_COMMITS = [
    (MARTA, "2026-10-02T10:14:00+05:30", "Initial commit: badge service skeleton", {
        "README.md": "# badge-service\n\nChecks TinkerCorp badges against door rules.\n",
        "badge.py": BADGE_PY_V1,
    }),
    (MARTA, "2026-10-02T16:47:00+05:30", "Add door controller config", {
        "config/settings.ini": "[controller]\nhost = doors.tinkercorp.lab\nport = 4417\nretry = 3\n",
        "config/secrets.env": (
            "# Door controller credentials. Do not share.\n"
            "CONTROLLER_USER=badge-svc\n"
            "CONTROLLER_PASSWORD=lobby-fern-2291\n"
            f"DOOR_OVERRIDE_CODE={FLAG_LOOSE_LIPS}\n"
        ),
    }),
    (OTTO, "2026-10-05T11:02:00+05:30", "Add badge expiry check", {
        "badge.py": BADGE_PY_V2,
    }),
    (OTTO, "2026-10-05T11:30:00+05:30", "Remove secrets.env, secrets do not belong in git", {
        "config/secrets.env": None,
        ".gitignore": "config/secrets.env\n",
    }),
    (MARTA, "2026-10-06T09:20:00+05:30", "README: explain where secrets live now", {
        "README.md": (
            "# badge-service\n\nChecks TinkerCorp badges against door rules.\n\n"
            "Secrets are no longer stored in this repo. Ask Otto for the\n"
            "controller credentials. (Yes, we deleted the old file. All good now.)\n"
        ),
    }),
]


def write_git_index(repo):
    """Rewrite .git/index with zeroed timestamps/inodes so the zip is identical
    on every run. Git notices the stat mismatch, re-hashes and sees no change."""
    env = git_env(OTTO, "2026-10-06T09:20:00+05:30")
    staged = subprocess.run(["git", "ls-files", "-s"], cwd=repo, env=env, check=True,
                            capture_output=True, text=True).stdout.splitlines()
    body = b""
    for row in staged:
        meta, path = row.split("\t", 1)
        mode, sha, _stage = meta.split()
        size = os.path.getsize(os.path.join(repo, path))
        entry = struct.pack(">10I", 0, 0, 0, 0, 0, 0, int(mode, 8), 0, 0, size)
        entry += bytes.fromhex(sha) + struct.pack(">H", min(len(path), 0xFFF)) + path.encode()
        entry += b"\0" * (8 - len(entry) % 8)  # 1-8 NULs, keeps entries 8-byte aligned
        body += entry
    data = b"DIRC" + struct.pack(">II", 2, len(staged)) + body
    with open(os.path.join(repo, ".git", "index"), "wb") as f:
        f.write(data + hashlib.sha1(data).digest())


def git_env(author, date):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": author[0], "GIT_AUTHOR_EMAIL": author[1], "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_NAME": author[0], "GIT_COMMITTER_EMAIL": author[1], "GIT_COMMITTER_DATE": date,
    })
    return env


def zip_tree(root, arc_root):
    """Zip a directory with sorted entries and fixed timestamps."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for folder, dirs, files in os.walk(root):
            dirs.sort()
            rel_dir = os.path.relpath(folder, root)
            arc_dir = arc_root if rel_dir == "." else f"{arc_root}/{rel_dir.replace(os.sep, '/')}"
            info = zipfile.ZipInfo(arc_dir + "/", ZIP_TIME)
            info.external_attr = (0o40755 << 16) | 0x10
            zf.writestr(info, b"")
            for name in sorted(files):
                with open(os.path.join(folder, name), "rb") as f:
                    data = f.read()
                info = zipfile.ZipInfo(f"{arc_dir}/{name}", ZIP_TIME)
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, data)
    return buf.getvalue()


def make_loose_lips_challenge():
    if not shutil.which("git"):
        raise SystemExit("Loose Lips needs the `git` command to build its repo.")
    with tempfile.TemporaryDirectory() as tmp:
        repo = os.path.join(tmp, REPO_NAME)
        os.makedirs(repo)
        env = git_env(MARTA, REPO_COMMITS[0][1])
        subprocess.run(["git", "init", "-q", "--template=", repo], env=env, check=True)
        subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/main"], cwd=repo, env=env, check=True)
        for author, date, message, changes in REPO_COMMITS:
            env = git_env(author, date)
            for path, content in changes.items():
                full = os.path.join(repo, path)
                if content is None:
                    subprocess.run(["git", "rm", "-q", path], cwd=repo, env=env, check=True)
                    continue
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8", newline="\n") as f:
                    f.write(content)
                subprocess.run(["git", "add", path], cwd=repo, env=env, check=True)
            subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", message],
                           cwd=repo, env=env, check=True)
        write_git_index(repo)
        write_bytes("badge_service_repo.zip", zip_tree(repo, REPO_NAME))


# --- 5. Locked Briefcase ------------------------------------------------------
# A ZipCrypto-protected zip (the classic "Zip 2.0" encryption that unzip,
# 7-Zip and Windows Explorer can all open). The password is built from two
# details in Fennel's desk note: first car's name + office door number.

def _crc_table():
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)
    return table


CRC_TABLE = _crc_table()


class ZipCrypto:
    """Traditional PKWARE encryption, per the ZIP APPNOTE section 6.1."""

    def __init__(self, password):
        self.keys = [0x12345678, 0x23456789, 0x34567890]
        for byte in password.encode():
            self._update(byte)

    def _crc(self, crc, byte):
        return (crc >> 8) ^ CRC_TABLE[(crc ^ byte) & 0xFF]

    def _update(self, byte):
        k = self.keys
        k[0] = self._crc(k[0], byte)
        k[1] = ((k[1] + (k[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k[2] = self._crc(k[2], k[1] >> 24)

    def encrypt(self, data):
        out = bytearray()
        for byte in data:
            temp = (self.keys[2] | 2) & 0xFFFF
            out.append(byte ^ (((temp * (temp ^ 1)) >> 8) & 0xFF))
            self._update(byte)
        return bytes(out)


def encrypted_zip(files, password, seed):
    """Build a zip whose entries are deflated then ZipCrypto-encrypted."""
    rng = random.Random(seed)
    year, month, day, hour, minute, second = ZIP_TIME
    dos_date = ((year - 1980) << 9) | (month << 5) | day
    dos_time = (hour << 11) | (minute << 5) | (second // 2)
    local, central = b"", b""
    for name, data in files:
        crc = zlib.crc32(data) & 0xFFFFFFFF
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        deflated = packer.compress(data) + packer.flush()
        header = bytes(rng.randrange(256) for _ in range(11)) + bytes([crc >> 24])
        payload = ZipCrypto(password).encrypt(header + deflated)
        fields = struct.pack("<HHHHHIII", 20, 0x0001, 8, dos_time, dos_date, crc, len(payload), len(data))
        central += (struct.pack("<IH", 0x02014B50, 0x0314) + fields
                    + struct.pack("<HHHHHII", len(name), 0, 0, 0, 0, 0o100644 << 16, len(local))
                    + name.encode())
        local += struct.pack("<I", 0x04034B50) + fields + struct.pack("<HH", len(name), 0) + name.encode() + payload
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(files), len(files), len(central), len(local), 0)
    return local + central + end


def make_briefcase_challenge():
    contents = f"""\
LOCKED BRIEFCASE - property of D. Vell, Head of Facilities

Inventory:
  1 x spare master keycard (do NOT lend to the intern again)
  1 x floor plan, levels B1-B2, server room marked in red
  3 x granola bars (emergency)
  1 x note to self: {FLAG_BRIEFCASE}
"""
    write_bytes("locked_briefcase.zip",
                encrypted_zip([("briefcase_contents.txt", contents.encode())], BRIEFCASE_PASSWORD, seed=417))

    write_text("desk_note.txt", """\
Heron - Fennel again.

Dorian Vell (Head of Facilities) keeps a locked zip on the shared drive,
locked_briefcase.zip. I copied it. I also had ten seconds alone at his desk.

Sticky note on his monitor, word for word:
  "briefcase pw = name of my first car + my office door number.
   all lowercase, no spaces. DO NOT FORGET AGAIN, DORIAN."

What else I saw on the desk:
  - Framed photo of Dorian next to a tiny green hatchback. Caption:
    "Me and my first car, Gherkin. Rest in peace, 2014."
  - Photo of his current car, a grey estate he calls "The Fridge".
  - His staff badge: Dorian Vell, Facilities, badge no. 5521.
  - The sign on his office door: "D. VELL - FACILITIES - ROOM 417".
  - A mug that says "World's Okayest Boss". Accurate.

He uses personal details as passwords. Please tell me we don't.

- F
""")


if __name__ == "__main__":
    os.makedirs(OUT_DIR, exist_ok=True)
    make_cipher_challenge()
    make_logbook_challenge()
    make_hash_challenge()
    make_loose_lips_challenge()
    make_briefcase_challenge()
