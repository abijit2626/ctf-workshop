"""
Automated end-to-end check for all 33 challenge flags across all 6 categories.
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

import yaml

WEB_BASE = "http://localhost:5000"
CTFD_BASE = "http://localhost:8000"
SHELL_BASE = "http://localhost:7681"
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
    "stego_qr": "flag{qr_c0d3_sc4n_m3}",
    # Prerequisites (story-free; the story lives in the board's Operations section)
    "spy_cipher": "flag{tw0_l4y3rs_0f_d1sgu1s3}",
    "spy_redacted": "flag{bl4ck_b4rs_c0v3r_n0th1ng}",
    "spy_logbook": "flag{3am_l0g1ns_4r3_n3v3r_g00d}",
    "spy_hash": "flag{stapl3rsaurus}",
    "spy_loose_lips": "flag{g1t_n3v3r_f0rg3ts}",
    "spy_briefcase": "flag{d00r_numb3r_1s_n0t_4_p4ssw0rd}",
    # Extras (board 25-28)
    "blue_phish": "flag{tinkercorp-salary-check.example}",
    "blue_night_watch": "flag{helpdesk_adm1n}",
    "web_ch10": "flag{d0t_d0t_sl4sh_3sc4p3s_th3_f0ld3r}",
    "web_ch11": "flag{w34k_s3cr3ts_f0rg3_b4dg3s}",
    # Hard (board 29-33)
    "hard_encoded": "flag{3nc0d3d_tw1c3_st1ll_c4ught}",
    "hard_slow_leak": "flag{dns_1s_4_l34ky_p1p3}",
    "hard_ecb": "flag{3cb_bl0cks_cut_4nd_p4st3d}",
    "hard_race": "flag{tw0_r3qu3sts_0n3_v0uch3r}",
    "hard_door": "flag{h4nd_r0ll3d_pr0t0c0l_p1ck3d}",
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


def wait_for_ctfd(timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(CTFD_BASE + "/", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(1)
    return False


def wait_for_shell(timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(SHELL_BASE + "/healthz", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(1)
    return False


def wait_for_port(port, timeout=30, probe=None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=2) as s:
                s.settimeout(2)
                if probe:
                    s.sendall(probe)
                if s.recv(1):
                    return True
        except OSError:
            pass
        time.sleep(0.5)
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
        if not send_lines:
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
        else:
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
    http_probe = b"GET / HTTP/1.1\r\nHost: probe\r\n\r\n"
    check("webapp reachable", wait_for_web())
    check("CTFd reachable", wait_for_ctfd())
    check("board (8001) reachable", wait_for_port(8001, probe=http_probe))
    check("shell launcher reachable", wait_for_shell())
    req = urllib.request.Request(SHELL_BASE + "/shell/")
    req.add_header("Cookie", "role=user")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            shell_unauth = r.read().decode("utf-8", errors="replace")
        check(
            "shell launcher prompts login on non-CTFd cookie",
            "Sign in required" in shell_unauth and "/shell/login" in shell_unauth,
        )
    except Exception as e:
        check("shell launcher prompts login on non-CTFd cookie", False, str(e))
    for port in (2121, 9200, 7331, 2100, 4444, 8080, 5151):
        probe = http_probe if port == 8080 else (b"probe!" if port == 5151 else None)
        check(f"recon port {port} reachable", wait_for_port(port, probe=probe))
    check("corp file share (10021) reachable", wait_for_port(10021))
    check("corp intranet (10080) reachable", wait_for_port(10080, probe=http_probe))
    check("corp ops server (10022) reachable", wait_for_port(10022))
    check("corp Nightingale portal (10090) reachable", wait_for_port(10090, probe=http_probe))

    print("\n=== Network Recon ===")
    banner = raw_tcp_exchange(7331, [])
    check("diagnostics port flag", EXPECTED["recon_diagnostics"] in banner)

    banner_9200 = raw_tcp_exchange(9200, [])
    check("port 9200 banner leaks host", "internal.tinkercorp.lab" in banner_9200)

    ftp = raw_tcp_exchange(2100, ["USER anonymous\r\n", "PASS x\r\n", "RETR flag.txt\r\n"])
    check("anonymous FTP flag", EXPECTED["recon_anon_ftp"] in ftp)

    ftp_notes = raw_tcp_exchange(2100, ["USER anonymous\r\n", "PASS x\r\n", "RETR notes.txt\r\n"])
    check("anonymous FTP notes.txt clue", "T1BFTiBTRVNBTUU=" in ftp_notes)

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
    check("ch7 own profile shows manager #87 clue", "#87" in ch7_own)
    ch7_idor, _ = http_get("/ch7/profile?user_id=87")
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
        "stego_qr": "05_team_offsite.png",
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

    try:
        with urllib.request.urlopen(f"{WEB_BASE}/static/challenges/lsb_starter.py", timeout=5) as r:
            starter = r.read().decode("utf-8", errors="replace")
        check("lsb_starter.py downloadable via portal", "____" in starter, f"{len(starter)} bytes")
    except Exception as e:
        check("lsb_starter.py downloadable via portal", False, str(e))

    if "stego_strings" in downloaded:
        text = downloaded["stego_strings"].decode(errors="replace")
        check("strings flag present in file bytes", EXPECTED["stego_strings"] in text)

    if "stego_ext_mismatch" in downloaded:
        text = downloaded["stego_ext_mismatch"].decode(errors="replace")
        check("extension-mismatch flag present in file bytes", EXPECTED["stego_ext_mismatch"] in text)
        check("extension-mismatch file is actually a PNG", downloaded["stego_ext_mismatch"].startswith(b"\x89PNG"))

    with tempfile.TemporaryDirectory() as tmpdir:
        if "stego_exif" in downloaded:
            tmp = f"{tmpdir}/exif.jpg"
            with open(tmp, "wb") as f:
                f.write(downloaded["stego_exif"])
            try:
                out = subprocess.run(["exiftool", tmp], capture_output=True, text=True).stdout
            except FileNotFoundError:
                from PIL import Image
                out = str(dict(Image.open(tmp).getexif()))
            check("EXIF flag present", EXPECTED["stego_exif"] in out)

        if "stego_lsb" in downloaded:
            tmp = f"{tmpdir}/lsb.png"
            with open(tmp, "wb") as f:
                f.write(downloaded["stego_lsb"])
            out = subprocess.run(
                ["python3", "stego/decode_lsb.py", tmp], capture_output=True, text=True, cwd=BASE_DIR,
            ).stdout.strip()
            check("LSB decode matches flag", out == EXPECTED["stego_lsb"], out)

        if "stego_qr" in downloaded:
            tmp = f"{tmpdir}/qr.png"
            with open(tmp, "wb") as f:
                f.write(downloaded["stego_qr"])
            try:
                from pyzbar import pyzbar
                from PIL import Image
                decoded = pyzbar.decode(Image.open(tmp))
                texts = [d.data.decode() for d in decoded]
                check("QR code decodes to flag", EXPECTED["stego_qr"] in texts, str(texts))
            except ImportError:
                print("[SKIP] QR decode check - pyzbar not installed on this machine (fine, participants use their phone)")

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

    print("\n=== Extras: Blue Team, File Clerk, Forged Badge ===")
    import email as email_lib
    import hmac

    # Phish Tank: headers show the fake, the attachment holds the harvest site.
    try:
        raw_eml = download("payroll_update.eml")
        host = EXPECTED["blue_phish"][len("flag{"):-1]
        check("phish harvest host not readable in the raw email", host.encode() not in raw_eml)
        msg = email_lib.message_from_bytes(raw_eml)
        check("phish From domain is a lookalike", msg["From"].endswith("@tlnkercorp.example>"))
        check("phish Reply-To differs from From", "quickmail.example" in msg["Reply-To"])
        check("phish fails SPF and DMARC", "spf=fail" in msg["Authentication-Results"] and "dmarc=fail" in msg["Authentication-Results"])
        parts = [p for p in msg.walk() if p.get_filename() == "Payroll_Verification.html"]
        page = parts[0].get_payload(decode=True).decode() if parts else ""
        actions = re.findall(r'<form[^>]*action="https://([^/"]+)/', page)
        check("phish attachment form posts to the flag host", actions == [host], str(actions))
        check("phish decoy links point at the real site", "https://www.tinkercorp.example/" in page)
        sed_cmd = ("sed -n '/^Content-Disposition: attachment/,/^--/p' | grep -E '^[A-Za-z0-9+/=]+$' | base64 -d")
        hinted = subprocess.run(["sh", "-c", sed_cmd], input=raw_eml, capture_output=True).stdout.decode()
        check("phish hint 3 command decodes the attachment", f'action="https://{host}/' in hinted)
        check("phish email carries no story", not any(w in raw_eml.decode() for w in STORY_WORDS + ("Divya",)))
    except Exception as e:
        check("phish tank solvable", False, str(e))

    # Night Watch: brute force IP -> its successful logon -> account it created.
    try:
        events = [json.loads(l) for l in download("winlogon_events.jsonl").decode().splitlines()]
        check("night watch log has a few hundred events", 250 <= len(events) <= 600, str(len(events)))
        fails = {}
        for e in events:
            if e["EventID"] == 4625:
                fails[e["IpAddress"]] = fails.get(e["IpAddress"], 0) + 1
        top_ip = max(fails, key=fails.get)
        check("night watch attacker has the most failed logons", not top_ip.startswith("10.") and fails[top_ip] > 3 * sorted(fails.values())[-2])
        wins = [e for e in events if e["EventID"] == 4624 and e["IpAddress"] == top_ip]
        check("night watch attacker gets in exactly once over RDP", len(wins) == 1 and wins[0]["LogonType"] == 10)
        created = [e for e in events if e["EventID"] == 4720]
        check("night watch has a decoy account creation", len(created) == 2)
        made = [e["TargetUserName"] for e in created
                if wins and e["SubjectUserName"] == wins[0]["TargetUserName"] and e["TimeCreated"] > wins[0]["TimeCreated"]]
        check("night watch backdoor account is the flag", ["flag{%s}" % m for m in made] == [EXPECTED["blue_night_watch"]], str(made))
        check("night watch grep hint matches the format", '"EventID": 4625' in download("winlogon_events.jsonl").decode())
    except Exception as e:
        check("night watch solvable", False, str(e))

    # File Clerk: ../ escapes the public folder.
    clerk, _ = http_get("/ch10")
    check("ch10 lists public files", "changelog.txt" in clerk and EXPECTED["web_ch10"] not in clerk)
    changelog, _ = http_get("/ch10/download?file=changelog.txt")
    check("ch10 changelog names the private notes", "/srv/clerk/private/admin_notes.txt" in changelog)
    try:
        http_get("/ch10/download?file=admin_notes.txt")
        check("ch10 notes not in the public folder", False)
    except urllib.error.HTTPError as e:
        check("ch10 notes not in the public folder", e.code == 404)
    traversal, _ = http_get("/ch10/download?file=../private/admin_notes.txt")
    check("ch10 path traversal flag", EXPECTED["web_ch10"] in traversal)
    try:
        http_get("/ch10/download?file=../../../../app/app.py")
        check("ch10 never reads the real disk", False)
    except urllib.error.HTTPError as e:
        check("ch10 never reads the real disk", e.code == 404)

    # Forged Badge: crack the HS256 secret with wordlist.txt, re-sign as admin.
    try:
        _, badge_headers = http_get("/ch11")
        token = re.search(r"badge=([A-Za-z0-9_.-]+)", badge_headers.get("Set-Cookie", "")).group(1)
        check("ch11 badge cookie is not HttpOnly", "HttpOnly" not in badge_headers.get("Set-Cookie", ""))

        def b64e(data):
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

        def b64d(part):
            return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))

        h, p, sig = token.split(".")
        check("ch11 visitor badge has role visitor", json.loads(b64d(p))["role"] == "visitor")
        words = download("wordlist.txt").decode().split()
        secret = [w for w in words if hmac.compare_digest(
            hmac.new(w.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest(), b64d(sig))]
        check("ch11 secret is in wordlist.txt", len(secret) == 1)
        starter = download("jwt_starter.py").decode()
        check("ch11 starter has one blank", starter.count("____") == 1)
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "wordlist.txt"), "w") as f:
                f.write("\n".join(words) + "\n")
            with open(os.path.join(tmp, "solved.py"), "w") as f:
                f.write(starter.replace("____", "word").replace('NEW_ROLE = "visitor"', 'NEW_ROLE = "admin"'))
            out = subprocess.run([sys.executable, "-I", "solved.py", token], cwd=tmp, capture_output=True, text=True).stdout
        forged = out.split()[-1] if out.split() else ""

        def badge_page(value):
            req = urllib.request.Request(WEB_BASE + "/ch11")
            req.add_header("Cookie", "badge=" + value)
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.read().decode()

        check("ch11 visitor badge has no flag", EXPECTED["web_ch11"] not in badge_page(token))
        check("ch11 starter forges an admin badge", EXPECTED["web_ch11"] in badge_page(forged), out.strip())
        unsigned = b64e(b'{"alg":"none","typ":"JWT"}') + "." + b64e(b'{"role":"admin"}') + "."
        check("ch11 rejects alg none", EXPECTED["web_ch11"] not in badge_page(unsigned))
        edited = h + "." + b64e(b'{"role":"admin"}') + "." + sig
        check("ch11 rejects an edited role with the old signature", EXPECTED["web_ch11"] not in badge_page(edited))
    except Exception as e:
        check("forged badge solvable", False, str(e))

    print("\n=== Hard: Encoded Command, Slow Leak, Cut & Paste, Double Spend, Lockpick ===")
    import gzip
    import threading

    # Encoded Command: Word -> hidden PowerShell -> UTF-16LE Base64 -> gzip Base64 -> flag.
    try:
        raw = download("sysmon_process.jsonl").decode()
        check("encoded command flag not readable in the raw log", EXPECTED["hard_encoded"] not in raw)
        procs = [json.loads(l) for l in raw.splitlines()]
        from_word = [p for p in procs if p["ParentImage"].upper().endswith("WINWORD.EXE")]
        check("encoded command: Word starts exactly one process", len(from_word) == 1)
        enc = re.search(r"-enc ([A-Za-z0-9+/=]+)", from_word[0]["CommandLine"]).group(1)
        stage1 = base64.b64decode(enc).decode("utf-16-le")
        check("encoded command layer 1 is not the flag yet", EXPECTED["hard_encoded"] not in stage1 and "H4sI" in stage1)
        stage2 = gzip.decompress(base64.b64decode(re.search(r"\$s='([^']+)'", stage1).group(1))).decode()
        check("encoded command layer 2 holds the implant flag", f"'{EXPECTED['hard_encoded']}'" in stage2)
        decoys = [p for p in procs if "-EncodedCommand" in p["CommandLine"]]
        check("encoded command has harmless encoded decoys",
              len(decoys) == 2 and all("Get-Service" in base64.b64decode(p["CommandLine"].split()[-1]).decode("utf-16-le") for p in decoys))
        check("encoded command stage 2 is inert", "Invoke-" not in stage2 and "IEX" not in stage2)
    except Exception as e:
        check("encoded command solvable", False, str(e))

    # Slow Leak: the hint's pipeline rebuilds the file.
    try:
        raw = download("dns_queries.log")
        check("slow leak flag not readable in the raw log", EXPECTED["hard_slow_leak"].encode() not in raw)
        pipeline = ("grep cdn-metrics | grep TXT | awk '{print $4}' | sort -u | cut -d. -f1 | cut -d- -f2 "
                    "| tr -d '\\n' | tr a-z A-Z | base32 -d")
        rebuilt = subprocess.run(["sh", "-c", pipeline], input=raw, capture_output=True).stdout.decode()
        check("slow leak hint pipeline rebuilds the file", EXPECTED["hard_slow_leak"] in rebuilt and rebuilt.startswith("FILE "))
        leak_lines = [l for l in raw.decode().splitlines() if ".t.cdn-metrics.example" in l]
        check("slow leak comes from one client", len({l.split()[1] for l in leak_lines}) == 1)
        seqs = [int(l.split()[3].split("-")[0]) for l in leak_lines]
        check("slow leak chunks arrive out of order with repeats", seqs != sorted(seqs) and len(seqs) > len(set(seqs)))
    except Exception as e:
        check("slow leak solvable", False, str(e))

    # Cut & Paste: two registrations, three blocks, admin.
    def register_profile(name):
        body = urllib.parse.urlencode({"name": name}).encode()
        req = urllib.request.Request(WEB_BASE + "/ch12/register", data=body, method="POST")

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        try:
            urllib.request.build_opener(NoRedirect).open(req, timeout=5)
        except urllib.error.HTTPError as e:
            return bytes.fromhex(re.search(r"profile=([0-9a-f]+)", e.headers.get("Set-Cookie", "")).group(1))
        raise RuntimeError("no redirect from /ch12/register")

    def profile_page(cookie_hex):
        req = urllib.request.Request(WEB_BASE + "/ch12", headers={"Cookie": "profile=" + cookie_hex})
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.read().decode()

    try:
        guest = register_profile("A" * 12)
        check("ch12 guest profile has no flag", EXPECTED["hard_ecb"] not in profile_page(guest.hex()))
        same = register_profile("A" * 43)
        check("ch12 is ECB (43 A's give two equal blocks)", same[16:32] == same[32:48])
        admin_block = register_profile("B" * 11 + "admin" + "\x0b" * 11)[16:32]
        check("ch12 cut and paste gives admin", EXPECTED["hard_ecb"] in profile_page((guest[:32] + admin_block).hex()))
        check("ch12 names cannot inject fields", "role: <strong>guest" in profile_page(register_profile("x&role=admin").hex()))
        check("ch12 rejects a garbage cookie", "Profile rejected" in profile_page("00" * 16))
    except Exception as e:
        check("cut and paste solvable", False, str(e))

    # Double Spend: sequential redeem is refused, parallel redeems double up.
    def wallet_post(wallet, path, data=None):
        req = urllib.request.Request(WEB_BASE + path, data=urllib.parse.urlencode(data or {}).encode(),
                                     headers={"Cookie": "wallet=" + wallet}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.read().decode()
        except urllib.error.HTTPError as e:
            return e.read().decode()

    try:
        _, headers = http_get("/ch13")
        wallet = re.search(r"wallet=([0-9a-f]{16})", headers.get("Set-Cookie", "")).group(1)
        wallet_post(wallet, "/ch13/redeem", {"code": "WELCOME500"})
        check("ch13 second redeem in a row is refused",
              "already used" in wallet_post(wallet, "/ch13/redeem", {"code": "WELCOME500"}))
        check("ch13 one voucher cannot buy the key", EXPECTED["hard_race"] not in wallet_post(wallet, "/ch13/buy"))
        bought = False
        for _attempt in range(3):
            _, headers = http_get("/ch13")
            wallet = re.search(r"wallet=([0-9a-f]{16})", headers.get("Set-Cookie", "")).group(1)
            racers = [threading.Thread(target=wallet_post, args=(wallet, "/ch13/redeem", {"code": "WELCOME500"}))
                      for _ in range(4)]
            for t in racers:
                t.start()
            for t in racers:
                t.join()
            if EXPECTED["hard_race"] in wallet_post(wallet, "/ch13/buy"):
                bought = True
                break
        check("ch13 racing redeems buys the key", bought)
    except Exception as e:
        check("double spend solvable", False, str(e))

    # Lockpick: the capture decodes, and a hand-built session opens the server room.
    def door_frame(cmd, seq, payload):
        body = b"TD" + bytes([1, cmd, seq, len(payload)]) + payload
        check_byte = 0
        for b in body:
            check_byte ^= b
        return body + bytes([check_byte])

    def door_read(sock):
        data = b""
        while len(data) < 6 or len(data) < 7 + data[5]:
            chunk = sock.recv(512)
            if not chunk:
                break
            data += chunk
        return data

    try:
        capture = download("door_capture.txt").decode()
        frames = [bytes.fromhex(l[3:]) for l in capture.splitlines() if l.startswith((">>", "<<"))]
        check("lockpick capture frames all have valid checksums", frames and all(door_frame(f[3], f[4], f[6:-1]) == f for f in frames))
        check("lockpick capture never opens the server room", b"server-room:open" not in b"".join(frames))
        with socket.create_connection((HOST, 5151), timeout=5) as s:
            s.sendall(door_frame(1, 1, b"selftest"))
            token = door_read(s)[6:-1]
            s.sendall(door_frame(3, 2, bytes(4) + b"server-room"))
            check("lockpick rejects a wrong token", door_read(s)[3] == 0xEE)
            s.sendall(door_frame(3, 3, token + b"server-room"))
            check("lockpick opens the server room", EXPECTED["hard_door"].encode() in door_read(s))
        with socket.create_connection((HOST, 5151), timeout=5) as s:
            s.sendall(door_frame(1, 1, b"x")[:-1] + b"\x00")
            check("lockpick rejects a bad checksum", b"bad checksum" in door_read(s))
    except Exception as e:
        check("lockpick solvable", False, str(e))

    print("\n=== Challenge board ===")
    board_base = "http://localhost:8001"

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
        check("board lists all 33 challenges", board.count('class="card"') == 33)
        check("board index shows prepares-for badges", board.count('class="badge"') == 6)
        check("board index has no campaign story text", not any(w in board for w in STORY_WORDS))
        check("board accepts a correct flag", board_submit(1, EXPECTED["recon_diagnostics"]))
        spy_board = (
            (19, "spy_cipher", "The Agent&#39;s Cipher"), (20, "spy_redacted", "Redacted"),
            (21, "spy_logbook", "The Logbook"), (22, "spy_hash", "Crack the Hash"),
            (23, "spy_loose_lips", "Loose Lips"), (24, "spy_briefcase", "Locked Briefcase"),
            (25, "blue_phish", "Phish Tank"), (26, "blue_night_watch", "Night Watch"),
            (27, "web_ch10", "File Clerk"), (28, "web_ch11", "Forged Badge"),
            (29, "hard_encoded", "Encoded Command"), (30, "hard_slow_leak", "Slow Leak"),
            (31, "hard_ecb", "Cut &amp; Paste"), (32, "hard_race", "Double Spend"), (33, "hard_door", "Lockpick"),
        )
        for number, key, title in spy_board:
            name = title.replace("&#39;", "'").replace("&amp;", "&")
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
        if shutil.which("exiftool"):
            with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tf:
                tf.write(photo)
                tmp = tf.name
            try:
                exif_text = subprocess.run(["exiftool", tmp], capture_output=True, text=True).stdout
            finally:
                os.unlink(tmp)
        else:
            exif_text = photo.decode("latin-1")
        check("admin selfie EXIF leaks the ticket + flag", "4471" in exif_text and "flag{3x1f_s3lf13_l34ks}" in exif_text)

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


    print("\n=== Operations Set 2: admin tools, file share, ops server, portal ===")
    # Op3 S1 + S2 begin inside the IT admin's intranet account (from Op 2).
    try:
        anon = intranet_session()
        anon_page = get(anon, "/admin/files/ops_gateway.log")
        check("admin downloads need a login", "Staff login" in anon_page or "password" in anon_page.lower())
        try:
            get(divya, "/admin/files/ops_gateway.log")
            blocked = False
        except urllib.error.HTTPError as e:
            blocked = e.code == 403
        check("admin downloads are refused to a normal employee", blocked)
        check("admin portal lists the admin tools and the ops server port",
              "/admin/files/ops_gateway.log" in admin_portal and "10022" in admin_portal)
        gw_log = get(arjun, "/admin/files/ops_gateway.log")
        fails = {}
        for line in gw_log.splitlines():
            if '"POST /login HTTP/1.1" 401 ' in line:
                fails[line.split()[0]] = fails.get(line.split()[0], 0) + 1
        top_ip = max(fails, key=fails.get)
        check("gateway log: counting 401s points at an outside address", top_ip == "198.51.100.66" and not top_ip.startswith("10."))
        win = [l for l in gw_log.splitlines() if l.startswith(top_ip + " ") and '"POST /login HTTP/1.1" 302 ' in l]
        check("gateway log: intruder's login tag is the Op3 S1 flag",
              len(win) == 1 and win[0].endswith("session=flag{n1ghtj4r_l3ft_tr4cks}") and " nightjar " in win[0])
        check("gateway log has decoy session tags too", gw_log.count("session=flag{") > 20)

        vault = get(arjun, "/admin/files/ops_vault_export.txt")
        target_hash = re.search(r"^nightjar:([0-9a-f]{32})$", vault, re.M).group(1)
        policy = raw_tcp_exchange(FS, ["USER anonymous\r\n", "PASS x\r\n", "RETR ops_password_policy.txt\r\n", "QUIT\r\n"])
        words = [w.strip() for w in policy.splitlines() if w.strip()]
        cracked = [w for w in words if hashlib.md5(w.encode()).hexdigest() == target_hash]
        check("vault export points at the approved list on the file share", "ops_password_policy.txt" in vault)
        check("nightjar's MD5 cracks from the approved list", cracked == ["biryani99"], str(cracked))
        check("only nightjar's hash is in the list", sum(1 for h in re.findall(r":([0-9a-f]{32})$", vault, re.M)
              if any(hashlib.md5(w.encode()).hexdigest() == h for w in words)) == 1)
    except Exception as e:
        check("Set 2 admin tools reachable", False, str(e))

    # Op3 S3, Op4 S2, Op4 S3: the shared, read-only ops server, over real SSH.
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        print("  [SKIP] no ssh client on this machine: ops server checks skipped "
              "(install openssh-client and re-run to cover them)")
    else:
        askpass = os.path.join(tempfile.mkdtemp(), "askpass.sh")
        with open(askpass, "w") as f:
            f.write('#!/bin/sh\necho "$CTF_SSH_PW"\n')
        os.chmod(askpass, 0o700)

        def ops_run(command, password="biryani99", extra=()):
            env = dict(os.environ, CTF_SSH_PW=password, SSH_ASKPASS=askpass,
                       SSH_ASKPASS_REQUIRE="force", DISPLAY=os.environ.get("DISPLAY", ":0"))
            cmd = [ssh_bin, "-p", "10022", "-o", "StrictHostKeyChecking=no",
                   "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                   "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
                   *extra, f"nightjar@{HOST}"]
            if command is not None:
                cmd.append(command)
            r = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, timeout=30, start_new_session=True)
            return r.returncode, r.stdout + r.stderr

        try:
            code, out = ops_run("whoami", password="not-the-password")
            check("ops server rejects a wrong password", code != 0 and "Permission denied" in out)
            code, out = ops_run("whoami; cat .bash_history")
            check("ops server: nightjar / biryani99 logs in", code == 0 and out.startswith("nightjar"))
            check("ops server: intruder's history leads to the git repo", "nightingale-deploy" in out and "git log" in out)
            code, out = ops_run("cd nightingale-deploy && ls && git log -p")
            check("ops server: secrets.env is gone from the repo", "secrets.env" not in out.split("commit")[0])
            check("ops server: git history keeps the Op3 S3 flag", "DEPLOY_TOKEN=flag{g1t_h1st0ry_k33ps_s3cr3ts}" in out)
            check("ops server: git history keeps the portal login", "PORTAL_PASS=Quiet-Wings-2026" in out and ":10090" in out)
            code, out = ops_run("cat /srv/nightingale/keys/director.key; ls -la /srv/nightingale/keys")
            check("ops server: other keyholder notes are private", "Permission denied" in out and "-rw-------" in out)
            check("ops server: exactly one note is world-readable", out.count("-rw-r--r--") == 1 and "gopal.raman.key" in out)
            code, out = ops_run("cat /srv/nightingale/keys/gopal.raman.key; cat /etc/motd")
            check("ops server: the readable note holds the Op4 S2 flag", "flag{w0rld_r34d4bl3_00ps}" in out)
            check("ops server: the recipe's ingredients are on the server", "asset number" in out and "OPS-0419" in out)
            code, out = ops_run("unzip -p -P nightingale0419 /srv/nightingale/briefcase.zip")
            check("ops server: briefcase opens with the recipe password", "flag{n0_g4dg3t_ju5t_y0u}" in out and "Nightingale" in out)
            code, out = ops_run("unzip -p -P nightingale /srv/nightingale/briefcase.zip")
            check("ops server: briefcase rejects a wrong password", "flag{n0_g4dg3t" not in out)
            code, out = ops_run("ls /build; touch ~/x; touch /srv/nightingale/x; ls /tmp")
            check("ops server: no plain memo left in the image", "No such file" in out)
            check("ops server: files are read-only for players", out.count("Read-only file system") == 2)
            check("ops server: /tmp cannot be listed (no shared notes)", "cannot open directory '/tmp'" in out)
            code, out = ops_run(None, extra=("-W", "localhost:10090"))
            check("ops server: SSH forwarding is disabled", code != 0)
        except Exception as e:
            check("ops server reachable over SSH", False, str(e))

    # Op4 S1: the Nightingale portal.
    PORTAL = "http://localhost:10090"
    try:
        jar = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        first = jar.open(PORTAL + "/status", timeout=5).read().decode()
        check("portal status page needs a login", "Sign in" in first)
        bad_login = jar.open(PORTAL + "/login", urllib.parse.urlencode(
            {"username": "nightjar", "password": "wrong"}).encode(), timeout=5).read().decode()
        check("portal rejects a wrong password", "Access denied" in bad_login)
        page = jar.open(PORTAL + "/login", urllib.parse.urlencode(
            {"username": "nightjar", "password": "Quiet-Wings-2026"}).encode(), timeout=5).read().decode()
        check("portal: deploy login from git history works", "Programme status" in page)
        leak = re.search(r'title="([^"]*flag\{[^"]*)"', page)
        check("portal: redaction tooltip leaks the briefcase path + Op4 S1 flag",
              bool(leak) and "/srv/nightingale" in leak.group(1) and "flag{t00lt1p_t0ld_th3_s3cr3t}" in leak.group(1))
        visible = re.sub(r"<[^>]+>", " ", page)
        check("portal: the flag is not in the visible text", "flag{" not in visible)
    except Exception as e:
        check("portal reachable", False, str(e))

    print("\n=== Operations: board engine (stages, fragments, set final) ===")
    OP_FLAGS = {
        "op1": ["flag{f0und_th3_bu1ld1ng}", "flag{d34d_dr0p_r0t_47}",
                "flag{r3d4ct10n_str1k3s_ag41n}", "flag{s1d3_d00r_w1d3_0p3n}"],
        "op2": ["flag{1d0r_f1nds_th3_adm1n}", "flag{3x1f_s3lf13_l34ks}",
                "flag{sql1_r34ds_4ll_t1ck3ts}", "flag{n1ght_sh1ft_cl0ck3d_0ut}"],
        "op3": ["flag{n1ghtj4r_l3ft_tr4cks}", "flag{biryani99}", "flag{g1t_h1st0ry_k33ps_s3cr3ts}"],
        "op4": ["flag{t00lt1p_t0ld_th3_s3cr3t}", "flag{w0rld_r34d4bl3_00ps}", "flag{n0_g4dg3t_ju5t_y0u}"],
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
        check("operations index shows both sets live", "Coming soon" not in ops_index and ops_index.count('class="box final"') == 2)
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

        check("Set 1 revealed four ordered fragments", fragments[:4] == ["[1/4] THE", "[2/4] NEST", "[3/4] IS", "[4/4] OPEN"])
        check("Set 2 revealed five ordered fragments",
              fragments[4:] == ["[5/9] THIS", "[6/9] WAS", "[7/9] YOUR", "[8/9] ENTRY", "[9/9] TEST"], str(fragments[4:]))

        good = set_final_submit("set1", "the nest is open")
        check("Set 1 final accepts the assembled fragments", good.get("correct") is True)
        check("Set 1 final returns the set flag", good.get("flag") == "flag{th3_n3st_1s_0p3n}")
        check("Set 1 final shows the ending screen", good.get("ending_title") == "INFILTRATION COMPLETE")
        bad = set_final_submit("set1", "wrong words")
        check("Set 1 final rejects a wrong assembly", bad.get("correct") is False)

        good2 = set_final_submit("set2", "this was your entry test")
        check("Set 2 final accepts the assembled fragments", good2.get("correct") is True)
        check("Set 2 final returns the set flag", good2.get("flag") == "flag{th1s_w4s_y0ur_3ntry_t3st}")
        check("Set 2 final shows MISSION COMPLETE", good2.get("ending_title") == "MISSION COMPLETE")
        check("Set 2 ending reveals the twist", "Blackbox was TinkerHub all along" in good2.get("ending_body", "")
              and "It was how we found you" in good2.get("ending_body", ""))
        check("Set 2 final rejects the fragments out of order",
              set_final_submit("set2", "this was your test entry").get("correct") is False)
        check("Set 2 final does not accept Set 1's phrase",
              set_final_submit("set2", "the nest is open").get("correct") is False)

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


    print("\n=== Operations in CTFd (import plan) ===")
    try:
        sys.path.insert(0, os.path.join(BASE_DIR, "ctfd-import"))
        sys.dont_write_bytecode = True
        from import_ctfd import build_operation_challenges, render_description
        with open(os.path.join(BASE_DIR, "ctfd-import", "operations.yml"), encoding="utf-8") as f:
            plan = build_operation_challenges(yaml.safe_load(f))
        with open(os.path.join(BASE_DIR, "ctfd-import", "challenges.yml"), encoding="utf-8") as f:
            practice = yaml.safe_load(f)["challenges"]
        stages = [c for c in plan if c["title"].startswith("Op ")]
        check("import plan: 14 stages + 2 finals + 2 debriefs", len(stages) == 14 and len(plan) == 18)
        check("import plan: stage flags match the corp host",
              [c["flag"] for c in stages] == [f for flags in OP_FLAGS.values() for f in flags])
        chain = all(plan[i]["requires"] == plan[i - 1]["title"] for i in range(1, len(plan))
                    if "debrief" not in plan[i]["title"] and "debrief" not in plan[i - 1]["title"])
        check("import plan: every stage unlocks only after the one before",
              plan[0]["requires"] is None and chain)
        set2_start = next(c for c in plan if c["title"].startswith("Op 3.1"))
        check("import plan: Set 2 opens after the Set 1 final", set2_start["requires"] == "Set 1 final: Infiltration")
        frags = re.findall(r"Fragment recovered:\*\* `([^`]+)`", "\n".join(c["description"] for c in plan))
        check("import plan: all nine fragments shown once, in order",
              frags == ["[1/4] THE", "[2/4] NEST", "[3/4] IS", "[4/4] OPEN",
                        "[5/9] THIS", "[6/9] WAS", "[7/9] YOUR", "[8/9] ENTRY", "[9/9] TEST"], str(frags))
        by_title = {c["title"]: c for c in plan}
        f1, f2 = by_title["Set 1 final: Infiltration"], by_title["Set 2 final: Nightingale"]
        check("import plan: finals take the phrase, any capitals",
              f1["flag"] == "THE NEST IS OPEN" and f2["flag"] == "THIS WAS YOUR ENTRY TEST"
              and f1["flag_data"] == f2["flag_data"] == "case_insensitive")
        debrief = by_title["Set 2 debrief: Mission Complete"]
        check("import plan: Set 2 debrief holds the twist ending",
              "Blackbox was TinkerHub all along" in debrief["description"]
              and debrief["requires"] == "Set 2 final: Nightingale")
        check("import plan: no stage description leaks its own flag",
              all(c["flag"] not in c["description"] for c in stages))
        check("import plan: every stage has 3 hints", all(len(c["hints"]) == 3 for c in stages))
        rendered = render_description("\n".join(c["description"] for c in plan), "192.0.2.7",
                                      shell_url="https://ctf.example/shell/",
                                      intranet_url="https://intra.example", nightingale_url="https://ng.example")
        check("import plan: tunnel links replace the intranet, portal and terminal addresses",
              "https://intra.example" in rendered and "https://ng.example" in rendered
              and "https://ctf.example/shell/" in rendered
              and ":10080" not in rendered.replace("10.10.10.14:10080", "")
              and ":10090" not in rendered and "<SERVER_IP>" not in rendered)
        check("import plan: browser-terminal lab addresses are given for nc and ssh",
              "10.10.10.13" in rendered and "10.10.10.15" in rendered)
        titles = [c["title"] for c in practice + plan]
        check("import plan: challenge titles are unique", len(titles) == len(set(titles)))
    except Exception as e:
        check("Operations import plan builds", False, str(e))

    print("\n=== Summary ===")
    failed = [name for name, ok, _ in results if not ok]
    if failed:
        print(f"{len(failed)} check(s) FAILED: {', '.join(failed)}")
        sys.exit(1)
    print(f"All {len(results)} checks passed. Event is ready.")


if __name__ == "__main__":
    main()
