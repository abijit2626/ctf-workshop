"""
Automated end-to-end check for all 23 challenge flags across all 5 categories.
Run after `./event.sh up`. Exits non-zero if anything is broken.
"""
import base64
import codecs
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
import urllib.error
import urllib.request
import urllib.parse

WEB_BASE = "http://localhost:5000"
HOST = "localhost"

EXPECTED = {
    # Network Recon
    "recon_diagnostics": "flag{n3tw0rk_r3c0n_1s_ez}",
    "recon_anon_ftp": "flag{an0n_ftp_no_p4ssw0rd}",
    "recon_secret_cmd": "flag{s3nd_th3_r1ght_str1ng}",
    "recon_host_header": "flag{h0st_h34d3r_l34k}",
    # Web Exploitation
    "web_ch1": "flag{v13w_s0urc3_ftw}",
    "web_ch2": "flag{r0b0ts_txt_g1v3s_1t_away}",
    "web_ch3": "flag{c0mm3nts_ar3nt_s3cr3ts}",
    "web_ch4": "flag{1nsp3ct_th3_dom}",
    "web_ch5": "flag{c00k13_j4r_s3cr3ts}",
    "web_ch6": "flag{r0l3_fl1p_pr1v_3sc}",
    "web_ch7": "flag{1d0r_m4n4g3r_pwn3d}",
    "web_ch8": "flag{sql1_1s_n3v3r_s4f3}",
    "web_ch9": "flag{xss_st34ls_c00k13s}",
    # Steganography
    "stego_strings": "flag{str1ngs_f1nds_1t}",
    "stego_exif": "flag{ex1f_d4t4_l34ks}",
    "stego_ext_mismatch": "flag{n0t_4_txt_f1l3}",
    "stego_lsb": "flag{ls8_ls_my_f4v0r1t3}",
    # Prerequisites (story-free; the story lives in the board's Operations section)
    "spy_cipher": "flag{tw0_l4y3rs_0f_d1sgu1s3}",
    "spy_redacted": "flag{bl4ck_b4rs_c0v3r_n0th1ng}",
    "spy_logbook": "flag{3am_l0g1ns_4r3_n3v3r_g00d}",
    "spy_hash": "flag{stapl3rsaurus}",
    "spy_loose_lips": "flag{g1t_n3v3r_f0rg3ts}",
    "spy_briefcase": "flag{d00r_numb3r_1s_n0t_4_p4ssw0rd}",
}

# The story lives only in the board's Operations section. None of these may
# appear anywhere a prerequisite challenge shows text or files.
# The story campaign uses these names. Prerequisites must stay free of them.
STORY_WORDS = ("Blackbox", "Mira", "Nightingale")

results = []
BASE_DIR = __file__.rsplit("/", 1)[0] or "."


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}" + (f" - {detail}" if detail else ""))


def wait_for_web(timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(WEB_BASE + "/", timeout=2)
            return True
        except Exception:
            time.sleep(1)
    return False


def wait_for_port(port, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=2):
                return True
        except OSError:
            time.sleep(1)
    return False


def http_get(path):
    with urllib.request.urlopen(WEB_BASE + path, timeout=5) as r:
        return r.read().decode("utf-8", errors="replace"), dict(r.headers)


def http_post(path, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(WEB_BASE + path, data=body, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.read().decode("utf-8", errors="replace")


def raw_tcp_exchange(port, send_lines, read_timeout=2):
    s = socket.create_connection((HOST, port), timeout=5)
    s.settimeout(read_timeout)
    buf = b""
    try:
        buf += s.recv(4096)
    except socket.timeout:
        pass
    for line in send_lines:
        s.sendall(line if isinstance(line, bytes) else line.encode())
        time.sleep(0.15)
        try:
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            pass
    s.close()
    return buf.decode(errors="replace")


def http_over_socket(port, host_header):
    s = socket.create_connection((HOST, port), timeout=5)
    req = f"GET / HTTP/1.1\r\nHost: {host_header}\r\n\r\n"
    s.sendall(req.encode())
    s.settimeout(2)
    buf = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    except socket.timeout:
        pass
    s.close()
    return buf.decode(errors="replace")


def main():
    print("=== Waiting for services ===")
    check("webapp reachable", wait_for_web())
    check("board port reachable", wait_for_port(8000))
    for port in (2121, 9200, 7331, 2100, 4444, 8080):
        check(f"recon port {port} reachable", wait_for_port(port))
    check("corp file share (10021) reachable", wait_for_port(10021))
    check("corp intranet (10080) reachable", wait_for_port(10080))

    print("\n=== Network Recon ===")
    banner = raw_tcp_exchange(7331, [])
    check("diagnostics port flag", EXPECTED["recon_diagnostics"] in banner)

    ftp = raw_tcp_exchange(2100, ["USER anonymous\r\n", "PASS x\r\n", "RETR flag.txt\r\n"])
    check("anonymous FTP flag", EXPECTED["recon_anon_ftp"] in ftp)

    check("host-header clue on port 9200", "internal.tinkercorp.lab" in raw_tcp_exchange(9200, []))

    notes = raw_tcp_exchange(2100, ["USER anonymous\r\n", "PASS x\r\n", "RETR notes.txt\r\n"])
    check("secret phrase clue in notes.txt", "T1BFTiBTRVNBTUU=" in notes)

    secret = raw_tcp_exchange(4444, ["OPEN SESAME\n"])
    check("secret command flag", EXPECTED["recon_secret_cmd"] in secret)

    wrong_host = http_over_socket(8080, "whatever.com")
    check("host-header wrong host has no flag", EXPECTED["recon_host_header"] not in wrong_host)
    right_host = http_over_socket(8080, "internal.tinkercorp.lab")
    check("host-header correct host flag", EXPECTED["recon_host_header"] in right_host)

    print("\n=== Web Exploitation ===")
    html, _ = http_get("/ch1")
    check("ch1 view-source flag", EXPECTED["web_ch1"] in html)

    robots, _ = http_get("/robots.txt")
    check("ch2 robots.txt has disallow entry", "internal-9f3a2c" in robots)
    ch2_page, _ = http_get("/internal-9f3a2c")
    check("ch2 unlinked page flag", EXPECTED["web_ch2"] in ch2_page)

    ch3_page, _ = http_get("/ch3")
    check("ch3 html comment flag", EXPECTED["web_ch3"] in ch3_page)

    ch4_page, _ = http_get("/ch4")
    check("ch4 flag NOT in static HTML", EXPECTED["web_ch4"] not in ch4_page)
    ch4_api, _ = http_get("/ch4/api/status")
    check("ch4 flag present via live fetch/DOM data", EXPECTED["web_ch4"] in ch4_api)

    _, ch5_headers = http_get("/ch5")
    check("ch5 cookie flag", EXPECTED["web_ch5"] in ch5_headers.get("Set-Cookie", ""))

    ch6_default, _ = http_get("/ch6")
    check("ch6 default role has no flag", EXPECTED["web_ch6"] not in ch6_default)
    req = urllib.request.Request(WEB_BASE + "/ch6")
    req.add_header("Cookie", "role=admin")
    with urllib.request.urlopen(req, timeout=5) as r:
        ch6_admin = r.read().decode()
    check("ch6 admin role flag", EXPECTED["web_ch6"] in ch6_admin)

    ch7_own, _ = http_get("/ch7/profile?user_id=104")
    check("ch7 own profile has no flag", EXPECTED["web_ch7"] not in ch7_own)
    ch7_idor, _ = http_get("/ch7/profile?user_id=87")
    check("ch7 profile mentions manager", "#87" in ch7_own)
    check("ch7 IDOR flag", EXPECTED["web_ch7"] in ch7_idor)

    fail_page = http_post("/login", {"username": "admin", "password": "wrong"})
    check("ch8 rejects bad password", "Invalid username" in fail_page)
    bypass_page = http_post("/login", {"username": "admin' OR '1'='1' -- ", "password": "x"})
    check("ch8 SQLi bypass flag", EXPECTED["web_ch8"] in bypass_page)

    _, ch9_headers = http_get("/ch9/search?q=test")
    check("ch9 XSS flag sitting in cookie", EXPECTED["web_ch9"] in ch9_headers.get("Set-Cookie", ""))
    ch9_rendered, _ = http_get("/ch9/search?q=<b>hi</b>")
    check("ch9 reflects input unescaped (XSS-capable)", "<b>hi</b>" in ch9_rendered)

    print("\n=== Steganography ===")
    stego_files = {
        "stego_strings": "01_strings.png",
        "stego_exif": "02_exif.jpg",
        "stego_ext_mismatch": "03_vacation_photo.txt",
        "stego_lsb": "04_lsb.png",
    }
    downloaded = {}
    for key, fname in stego_files.items():
        try:
            with urllib.request.urlopen(f"{WEB_BASE}/static/challenges/{fname}", timeout=5) as r:
                data = r.read()
            downloaded[key] = data
            check(f"{fname} downloadable via portal", len(data) > 0, f"{len(data)} bytes")
        except Exception as e:
            check(f"{fname} downloadable via portal", False, str(e))

    starter, _ = http_get("/static/challenges/lsb_starter.py")
    check("LSB starter script downloadable", "____" in starter)

    if "stego_strings" in downloaded:
        text = downloaded["stego_strings"].decode(errors="replace")
        check("strings flag present in file bytes", EXPECTED["stego_strings"] in text)

    if "stego_ext_mismatch" in downloaded:
        text = downloaded["stego_ext_mismatch"].decode(errors="replace")
        check("extension-mismatch flag present in file bytes", EXPECTED["stego_ext_mismatch"] in text)
        check("extension-mismatch file is actually a PNG", downloaded["stego_ext_mismatch"].startswith(b"\x89PNG"))

    if "stego_exif" in downloaded:
        tmp = "/tmp/_selftest_exif.jpg"
        with open(tmp, "wb") as f:
            f.write(downloaded["stego_exif"])
        out = subprocess.run(["exiftool", tmp], capture_output=True, text=True).stdout
        check("EXIF flag present", EXPECTED["stego_exif"] in out)

    if "stego_lsb" in downloaded:
        tmp = "/tmp/_selftest_lsb.png"
        with open(tmp, "wb") as f:
            f.write(downloaded["stego_lsb"])
        out = subprocess.run(
            ["python3", "stego/decode_lsb.py", tmp], capture_output=True, text=True, cwd=BASE_DIR,
        ).stdout.strip()
        check("LSB decode matches flag", out == EXPECTED["stego_lsb"], out)

    print("\n=== Prerequisites ===")
    try:
        with urllib.request.urlopen(f"{WEB_BASE}/static/challenges/intercepted_transmission.txt", timeout=5) as r:
            transmission = r.read().decode("ascii")
        check("intercepted_transmission.txt downloadable via portal", len(transmission) > 0)
        check("cipher flag not readable in the raw file", EXPECTED["spy_cipher"] not in transmission)
        unpacked = base64.b64decode(transmission).decode()
        check("cipher flag still hidden after Base64 alone", EXPECTED["spy_cipher"] not in unpacked)
        check("cipher Base64 layer shows ROT13'd flag", "synt{" in unpacked)
        decoded = codecs.decode(unpacked, "rot13")
        check("cipher Base64 then ROT13 gives the flag", EXPECTED["spy_cipher"] in decoded)
        check("cipher decoded message has the joke", "vending machine" in decoded)
        check("cipher message carries no story", not any(w in decoded for w in STORY_WORDS))
    except Exception as e:
        check("cipher transmission decodes", False, str(e))

    dossier, _ = http_get("/dossier")
    check("dossier page has real block redactions", len(re.findall(r'class="redact">█+</span>', dossier)) >= 5)
    fake = re.search(r'class="redact">([^<█]+)</span>', dossier)
    check("dossier fake redaction holds the exact flag", bool(fake) and fake.group(1).strip() == EXPECTED["spy_redacted"])
    check("dossier redaction is black text on black", re.search(r"\.redact\s*\{[^}]*background:\s*#000;\s*color:\s*#000", dossier) is not None)
    check("dossier linked from portal home", 'href="/dossier"' in http_get("/")[0])

    def download(name):
        with urllib.request.urlopen(f"{WEB_BASE}/static/challenges/{name}", timeout=5) as r:
            return r.read()

    portal_home = http_get("/")[0]
    spy_files = ["tinkercorp_access.log", "vault_dump.txt", "wordlist.txt", "hash_starter.py",
                 "badge_service_repo.zip", "locked_briefcase.zip", "desk_note.txt"]
    check("phase 2 files linked from portal home", all(f"/static/challenges/{n}" in portal_home for n in spy_files))
    check("portal home carries no story", not any(w in portal_home for w in STORY_WORDS))
    for name in ("vault_dump.txt", "desk_note.txt", "hash_starter.py"):
        check(f"{name} carries no story", not any(w in download(name).decode() for w in STORY_WORDS))
    check("dossier page carries no story", not any(w in dossier for w in STORY_WORDS))

    # The Logbook: solve it the way the hints do (count 401s per IP).
    try:
        log_lines = download("tinkercorp_access.log").decode().splitlines()
        check("logbook has about 2,000 lines", 1800 <= len(log_lines) <= 2200, str(len(log_lines)))
        fails = {}
        for line in log_lines:
            if '"POST /login HTTP/1.1" 401 ' in line:
                fails[line.split()[0]] = fails.get(line.split()[0], 0) + 1
        top_ip = max(fails, key=fails.get)
        runner_up = sorted(fails.values())[-2]
        check("logbook intruder has the most failed logins", fails[top_ip] > runner_up and not top_ip.startswith("10."),
              f"{top_ip}: {fails[top_ip]} vs {runner_up}")
        success = [l for l in log_lines if l.startswith(top_ip + " ") and '"POST /login HTTP/1.1" 302 ' in l]
        check("logbook intruder login is at an odd hour", len(success) == 1 and ":03:" in success[0])
        check("logbook intruder login holds the exact flag",
              len(success) == 1 and success[0].endswith("session=" + EXPECTED["spy_logbook"]))
        check("logbook real flag appears exactly once", sum(EXPECTED["spy_logbook"] in l for l in log_lines) == 1)
        check("logbook has decoy session tags", sum("session=flag{" in l for l in log_lines) > 20)
        tags = [l for l in log_lines if "session=flag{" in l]
        check("logbook real flag is not the first or last tag", EXPECTED["spy_logbook"] not in tags[0] + tags[-1])
    except Exception as e:
        check("logbook solvable", False, str(e))

    # Crack the Hash: the wordlist cracks the hash, and the starter script works once the blank is filled.
    try:
        vault = download("vault_dump.txt").decode()
        target = re.search(r"o\.brandt\s+([0-9a-f]{32})", vault).group(1)
        words = download("wordlist.txt").decode().split()
        check("hash wordlist has about 200 words", 180 <= len(words) <= 220, str(len(words)))
        found = [w for w in words if hashlib.md5(w.encode()).hexdigest() == target]
        check("hash cracks to the exact flag", len(found) == 1 and "flag{%s}" % found[0] == EXPECTED["spy_hash"])
        starter = download("hash_starter.py").decode()
        check("hash starter has one blank", starter.count("____") == 1)
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "wordlist.txt"), "w") as f:
                f.write("\n".join(words) + "\n")
            with open(os.path.join(tmp, "solved.py"), "w") as f:
                f.write(starter.replace("____", "word.encode()"))
            out = subprocess.run([sys.executable, "-I", "solved.py"], cwd=tmp, capture_output=True, text=True).stdout
        check("hash starter finds the password once filled in", "flag{%s}" % out.split()[-1] == EXPECTED["spy_hash"], out.strip())
    except Exception as e:
        check("hash solvable", False, str(e))

    # Loose Lips: the flag is only in git history, never in the visible files.
    try:
        repo_zip = download("badge_service_repo.zip")
        check("loose lips flag not readable in the raw zip", EXPECTED["spy_loose_lips"].encode() not in repo_zip)
        zf = zipfile.ZipFile(io.BytesIO(repo_zip))
        work_files = [n for n in zf.namelist() if "/.git/" not in n and not n.endswith("/")]
        check("loose lips flag not in the current files",
              all(EXPECTED["spy_loose_lips"].encode() not in zf.read(n) for n in work_files))
        in_objects = any(
            EXPECTED["spy_loose_lips"].encode() in zlib.decompress(zf.read(n))
            for n in zf.namelist() if "/.git/objects/" in n and not n.endswith("/")
        )
        check("loose lips flag is in a git object", in_objects)
        if shutil.which("git"):
            with tempfile.TemporaryDirectory() as tmp:
                zf.extractall(tmp)
                repo = os.path.join(tmp, "badge-service")
                git = ["git", "-c", f"safe.directory={repo}", "-C", repo]
                history = subprocess.run(git + ["log", "-p"], capture_output=True, text=True).stdout
                status = subprocess.run(git + ["status", "--porcelain"], capture_output=True, text=True).stdout
            check("loose lips `git log -p` shows the flag", EXPECTED["spy_loose_lips"] in history)
            check("loose lips repo working tree is clean", status.strip() == "", status.strip())
    except Exception as e:
        check("loose lips solvable", False, str(e))

    # Locked Briefcase: the clue gives the password, and the password opens the zip.
    try:
        note = download("desk_note.txt").decode()
        car = re.search(r"my first car, (\w+)\.", note).group(1)
        door = re.search(r"ROOM (\d+)", note).group(1)
        password = (car + door).lower()
        briefcase = zipfile.ZipFile(io.BytesIO(download("locked_briefcase.zip")))
        contents = briefcase.read("briefcase_contents.txt", pwd=password.encode()).decode()
        check("briefcase opens with the password from the desk note", EXPECTED["spy_briefcase"] in contents, password)
        try:
            briefcase.read("briefcase_contents.txt", pwd=b"fridge5521")
            rejected = False
        except (RuntimeError, zipfile.BadZipFile, zlib.error):
            rejected = True
        check("briefcase rejects a wrong password", rejected)
        check("briefcase flag not readable in the raw zip", EXPECTED["spy_briefcase"].encode() not in download("locked_briefcase.zip"))
    except Exception as e:
        check("briefcase solvable", False, str(e))

    print("\n=== Challenge board ===")
    board_base = "http://localhost:8000"

    def board_submit(number, flag):
        req = urllib.request.Request(
            f"{board_base}/challenge/{number}/submit",
            data=json.dumps({"flag": flag}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.load(r)["correct"]

    try:
        with urllib.request.urlopen(board_base + "/", timeout=5) as r:
            board = r.read().decode()
        check("board lists all 23 challenges", board.count('class="card"') == 23)
        check("board index shows prepares-for badges", board.count('class="badge"') == 6)
        check("board index has no campaign story text", not any(w in board for w in STORY_WORDS))
        check("board accepts a correct flag", board_submit(1, EXPECTED["recon_diagnostics"]))
        spy_board = (
            (18, "spy_cipher", "The Agent&#39;s Cipher"), (19, "spy_redacted", "Redacted"),
            (20, "spy_logbook", "The Logbook"), (21, "spy_hash", "Crack the Hash"),
            (22, "spy_loose_lips", "Loose Lips"), (23, "spy_briefcase", "Locked Briefcase"),
        )
        for number, key, title in spy_board:
            name = title.replace("&#39;", "'")
            with urllib.request.urlopen(f"{board_base}/challenge/{number}", timeout=5) as r:
                page = r.read().decode()
            check(f"board challenge {number} page is {name}", f"<h1>{title}</h1>" in page)
            hints = []
            for i in range(3):
                with urllib.request.urlopen(f"{board_base}/challenge/{number}/hint/{i}", timeout=5) as r:
                    hints.append(json.load(r)["html"])
            check(f"board challenge {number} has 3 hints", all(hints))
            check(f"board challenge {number} text has no story",
                  not any(w in page + " ".join(hints) for w in STORY_WORDS))
            check(f"board challenge {number} accepts its flag", board_submit(number, EXPECTED[key]))
            check(f"board challenge {number} rejects a wrong flag", not board_submit(number, "flag{wrong}"))
    except Exception as e:
        check("board reachable", False, str(e))

    print("\n=== Operations: corp file share (Op 1) ===")
    FS = 10021
    banner = raw_tcp_exchange(FS, [])
    check("file share banner has the 'find the building' flag", "flag{f0und_th3_bu1ld1ng}" in banner)
    listing = raw_tcp_exchange(FS, ["USER anonymous\r\n", "PASS x\r\n", "LIST\r\n", "QUIT\r\n"])
    for name in ("weather_report.txt", "IT_onboarding.txt", "security_dossier.html"):
        check(f"file share lists {name}", name in listing)
    check("file share has about 10 files", 8 <= listing.count("-rw-r--r--") <= 12, str(listing.count("-rw-r--r--")))
    drop = raw_tcp_exchange(FS, ["USER anonymous\r\n", "PASS x\r\n", "RETR weather_report.txt\r\n", "QUIT\r\n"])
    packed = "".join(l for l in drop.splitlines() if l and not l[:3].isdigit())
    try:
        decoded = codecs.decode(base64.b64decode(packed).decode(), "rot13")
    except Exception:
        decoded = ""
    check("dead drop is Base64 then ROT13", "flag{d34d_dr0p_r0t_47}" in decoded)
    check("dead drop names the recruit", "Divya Nair" in decoded and "2047" in decoded)
    check("dead drop flag not readable before decoding", "flag{d34d_dr0p_r0t_47}" not in drop)
    dossier = raw_tcp_exchange(FS, ["USER anonymous\r\n", "PASS x\r\n", "RETR security_dossier.html\r\n", "QUIT\r\n"])
    check("dossier fake redaction leaks the login path", "/staff-portal-login" in dossier)
    check("dossier fake redaction holds the stage flag", "flag{r3d4ct10n_str1k3s_ag41n}" in dossier)
    check("dossier has real block redactions too", "\u2588" in dossier)

    print("\n=== Operations: corp intranet (Op 1 + Op 2) ===")
    import http.cookiejar
    INTRA = "http://localhost:10080"

    def intranet_session():
        jar = http.cookiejar.CookieJar()
        return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def post(opener, path, data):
        body = urllib.parse.urlencode(data).encode()
        with opener.open(INTRA + path, body, timeout=5) as r:
            return r.read().decode()

    def get(opener, path):
        with opener.open(INTRA + path, timeout=5) as r:
            return r.read().decode()

    try:
        home = urllib.request.urlopen(INTRA + "/", timeout=5).read().decode()
        check("intranet home hides the login (found via source/robots)", "/staff-portal-login" not in home.split("<!--")[0])
        check("intranet home source hints the side door", "side door" in home)
        robots = urllib.request.urlopen(INTRA + "/robots.txt", timeout=5).read().decode()
        check("intranet robots.txt discloses the login path", "/staff-portal-login" in robots)

        # Op1 S4: only Divya's unchanged default works
        other = intranet_session()
        bad = post(other, "/staff-portal-login", {"username": "nadia.oommen", "password": "Tinker@2046"})
        check("intranet rejects a changed-password account", "Login failed" in bad)
        divya = intranet_session()
        portal = post(divya, "/staff-portal-login", {"username": "divya.nair", "password": "Tinker@2047"})
        check("intranet: Divya's default password logs in (side door)", "flag{s1d3_d00r_w1d3_0p3n}" in portal)

        # Op2 S1: IDOR needs login, then exposes the admin
        try:
            urllib.request.urlopen(INTRA + "/api/employees/2041", timeout=5)
            unauth = False
        except urllib.error.HTTPError as e:
            unauth = e.code == 401
        check("intranet API requires login", unauth)
        admin_json = get(divya, "/api/employees/2041")
        check("intranet IDOR exposes the admin record + flag", "flag{1d0r_f1nds_th3_adm1n}" in admin_json and "Administrator" in admin_json)

        # Op2 S2: EXIF on the admin photo
        photo = urllib.request.urlopen(INTRA + "/intranet-static/photos/2041.jpg", timeout=5).read()
        tmp = "/tmp/_selftest_selfie.jpg"
        with open(tmp, "wb") as f:
            f.write(photo)
        exif = subprocess.run(["exiftool", tmp], capture_output=True, text=True).stdout
        check("admin selfie EXIF leaks the ticket + flag", "4471" in exif and "flag{3x1f_s3lf13_l34ks}" in exif)

        # Op2 S3: SQLi in the helpdesk
        scoped = get(divya, "/helpdesk?" + urllib.parse.urlencode({"q": "laptop"}))
        check("helpdesk normal search is scoped to the user", "4471" not in scoped)
        injected = get(divya, "/helpdesk?" + urllib.parse.urlencode({"q": "%' OR '1'='1' -- "}))
        check("helpdesk SQLi reveals ticket #4471 + flag", "4471" in injected and "flag{sql1_r34ds_4ll_t1ck3ts}" in injected)
        check("helpdesk SQLi leaks the admin temp password", "Helpdesk-Temp-4471" in injected)

        # Op2 S4: admin login
        arjun = intranet_session()
        admin_portal = post(arjun, "/staff-portal-login", {"username": "arjun.menon", "password": "Helpdesk-Temp-4471"})
        check("intranet: admin temp password logs in", "flag{n1ght_sh1ft_cl0ck3d_0ut}" in admin_portal)
        check("admin portal points to the ops server (Set 2 hook)", "ops server" in admin_portal)
    except Exception as e:
        check("intranet chain reachable", False, str(e))

    print("\n=== Operations: board engine (stages, fragments, set final) ===")
    OP_FLAGS = {
        "op1": ["flag{f0und_th3_bu1ld1ng}", "flag{d34d_dr0p_r0t_47}",
                "flag{r3d4ct10n_str1k3s_ag41n}", "flag{s1d3_d00r_w1d3_0p3n}"],
        "op2": ["flag{1d0r_f1nds_th3_adm1n}", "flag{3x1f_s3lf13_l34ks}",
                "flag{sql1_r34ds_4ll_t1ck3ts}", "flag{n1ght_sh1ft_cl0ck3d_0ut}"],
    }

    def op_stage_submit(op_id, n, flag):
        req = urllib.request.Request(
            f"{board_base}/operations/{op_id}/stage/{n}/submit",
            data=json.dumps({"flag": flag}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.load(r)

    def set_final_submit(set_id, answer):
        req = urllib.request.Request(
            f"{board_base}/operations/set/{set_id}/final",
            data=json.dumps({"answer": answer}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.load(r)

    try:
        with urllib.request.urlopen(board_base + "/operations", timeout=5) as r:
            ops_index = r.read().decode()
        check("operations index linked from board header", 'href="/operations"' in board)
        check("operations index lists the 4 operations", ops_index.count('class="card op-card"') == 4)
        check("operations index marks Set 2 coming soon", "Coming soon" in ops_index)
        check("operations index leaks no flags", "flag{" not in ops_index)

        fragments = []
        for op_id, flags in OP_FLAGS.items():
            with urllib.request.urlopen(f"{board_base}/operations/{op_id}", timeout=5) as r:
                page = r.read().decode()
            check(f"{op_id} page has a briefing and stages", "Mission briefing" in page and 'class="stage box"' in page)
            check(f"{op_id} page leaks no real flags", not re.search(r"flag\{[a-z0-9_]+\}", page))
            for n, flag in enumerate(flags, start=1):
                hint = urllib.request.urlopen(f"{board_base}/operations/{op_id}/stage/{n}/hint/0", timeout=5)
                check(f"{op_id} stage {n} serves a hint", b"html" in hint.read())
                res = op_stage_submit(op_id, n, flag)
                check(f"{op_id} stage {n} accepts its flag", res.get("correct") is True)
                if res.get("fragment"):
                    fragments.append(res["fragment"])
            check(f"{op_id} stage 1 rejects a wrong flag", op_stage_submit(op_id, 1, "flag{nope}")["correct"] is False)

        check("Set 1 revealed four ordered fragments", fragments == ["[1/4] THE", "[2/4] NEST", "[3/4] IS", "[4/4] OPEN"])

        coming = op_stage_submit("op3", 1, "anything")
        check("coming-soon stage is locked", coming.get("correct") is False and coming.get("locked") is True)

        good = set_final_submit("set1", "the nest is open")
        check("Set 1 final accepts the assembled fragments", good.get("correct") is True)
        check("Set 1 final returns the set flag", good.get("flag") == "flag{th3_n3st_1s_0p3n}")
        check("Set 1 final shows the ending screen", good.get("ending_title") == "INFILTRATION COMPLETE")
        bad = set_final_submit("set1", "wrong words")
        check("Set 1 final rejects a wrong assembly", bad.get("correct") is False)

        try:
            urllib.request.urlopen(board_base + "/operations/nope", timeout=5)
            missing_ok = False
        except urllib.error.HTTPError as e:
            missing_ok = e.code == 404
        check("unknown operation gives 404", missing_ok)
        with urllib.request.urlopen(board_base + "/static/progress.js", timeout=5) as r:
            check("progress module is served", b"window.Progress" in r.read())
    except Exception as e:
        check("operations engine reachable", False, str(e))

    print("\n=== Summary ===")
    failed = [name for name, ok, _ in results if not ok]
    if failed:
        print(f"{len(failed)} check(s) FAILED: {', '.join(failed)}")
        sys.exit(1)
    print(f"All {len(results)} checks passed. Event is ready.")


if __name__ == "__main__":
    main()
