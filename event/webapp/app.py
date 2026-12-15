"""
TinkerHub CTF - Web Exploitation round (9 challenges + the /dossier prerequisite).

ch1 : view page source          - flag hidden in raw HTML, invisible when rendered
ch2 : robots.txt / unlinked page - flag on a page not linked anywhere
ch3 : HTML comment              - flag inside <!-- -->
ch4 : inspect element           - flag injected into DOM after load, display:none
ch5 : cookie viewing            - flag stored directly in a cookie value
ch6 : cookie tampering          - role=user -> role=admin unlocks the flag
ch7 : IDOR                      - user_id=104 -> 87 returns someone else's flag
ch8 : SQL injection login       - ' OR '1'='1' -- style bypass
ch9 : reflected XSS             - injected script reads a flag out of a cookie
ch10: path traversal           - ../ escapes a download folder (fake, in-memory files)
ch11: weak JWT secret           - crack the HS256 badge secret, re-sign as admin
ch12: AES-ECB cut and paste     - rearrange encrypted profile blocks into role=admin
ch13: race condition            - redeem a one-time voucher twice at the same moment
dossier : fake redaction        - flag "redacted" with black-on-black styling only

Flask + in-memory sqlite (used only for ch8), no external services, offline.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import posixpath
import secrets
import sqlite3
import tempfile
import threading
import time
import zlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import Flask, render_template, request, g, make_response, redirect

app = Flask(__name__)

FLAGS = {
    "ch1": "flag{v13w_s0urc3_ftw}",
    "ch2": "flag{r0b0ts_txt_g1v3s_1t_away}",
    "ch3": "flag{c0mm3nts_ar3nt_s3cr3ts}",
    "ch4": "flag{1nsp3ct_th3_dom}",
    "ch5": "flag{c00k13_j4r_s3cr3ts}",
    "ch6": "flag{r0l3_fl1p_pr1v_3sc}",
    "ch7": "flag{1d0r_m4n4g3r_pwn3d}",
    "ch8": "flag{sql1_1s_n3v3r_s4f3}",
    "ch9": "flag{xss_st34ls_c00k13s}",
    "ch10": "flag{d0t_d0t_sl4sh_3sc4p3s_th3_f0ld3r}",
    "ch11": "flag{w34k_s3cr3ts_f0rg3_b4dg3s}",
    "ch12": "flag{3cb_bl0cks_cut_4nd_p4st3d}",
    "ch13": "flag{tw0_r3qu3sts_0n3_v0uch3r}",
    "dossier": "flag{bl4ck_b4rs_c0v3r_n0th1ng}",
}

DB_PATH = "file:tinkerdb?mode=memory&cache=shared"
_keepalive = sqlite3.connect(DB_PATH, uri=True)  # keeps the in-memory db alive for app lifetime


MAX_SQL_PROGRESS_CALLS = 200  # x1000 SQLite VM steps; aborts runaway injected queries
MAX_SQL_LENGTH = 4096  # bounds zeroblob/randomblob/string allocations in ch8 SQLi


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, uri=True)
        g.db.execute("PRAGMA query_only = ON")
        if hasattr(g.db, "setlimit"):
            g.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SQL_LENGTH)
        calls = [0]

        def over_budget():
            calls[0] += 1
            return calls[0] > MAX_SQL_PROGRESS_CALLS

        g.db.set_progress_handler(over_budget, 1000)
    return g.db


def init_db():
    conn = sqlite3.connect(DB_PATH, uri=True)
    conn.execute("DROP TABLE IF EXISTS users")
    conn.execute("CREATE TABLE users (username TEXT, password TEXT)")
    conn.execute("INSERT INTO users VALUES ('admin', 's3cr3t-only-admin-knows')")
    conn.commit()
    conn.close()


init_db()


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.after_request
def set_cache_headers(resp):
    # Prevent Cloudflare/proxies from caching challenge pages or stripping HTML comments.
    if not request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store, no-transform"
    return resp


# Fake "profile" data for the IDOR challenge (ch7).
PROFILES = {
    87: {"username": "manager_ravi", "note": "Private note: executive dashboard code below.", "secret": FLAGS["ch7"]},
    104: {"username": "guest_dana", "note": "Standard employee account.", "secret": None, "manager": 87},
}


@app.route("/")
def index():
    return render_template("index.html")


# --- ch1: view page source -------------------------------------------------

@app.route("/ch1")
def ch1():
    return render_template("ch1.html", flag=FLAGS["ch1"])


# --- ch2: robots.txt / unlinked page ----------------------------------------

@app.route("/robots.txt")
def robots():
    return (
        "User-agent: *\n"
        "Disallow: /internal-9f3a2c\n",
        200,
        {"Content-Type": "text/plain"},
    )


@app.route("/internal-9f3a2c")
def ch2():
    return render_template("ch2.html", flag=FLAGS["ch2"])


# --- ch3: HTML comment ------------------------------------------------------

@app.route("/ch3")
def ch3():
    return render_template("ch3.html", flag=FLAGS["ch3"])


# --- ch4: inspect element (hidden DOM node injected after load) ------------

@app.route("/ch4")
def ch4():
    return render_template("ch4.html")


@app.route("/ch4/api/status")
def ch4_api_status():
    return {"status": "ok", "debug_message": f"debug: {FLAGS['ch4']}"}


# --- ch5: cookie viewing (read-only) ----------------------------------------

@app.route("/ch5")
def ch5():
    resp = make_response(render_template("ch5.html"))
    resp.set_cookie("debug_flag", FLAGS["ch5"])
    return resp


# --- ch6: cookie tampering (role=user -> role=admin) ------------------------

@app.route("/ch6")
def ch6():
    role = request.cookies.get("role", "user")
    resp = make_response(render_template("ch6.html", role=role, flag=FLAGS["ch6"] if role == "admin" else None))
    if "role" not in request.cookies:
        resp.set_cookie("role", "user")
    return resp


# --- ch7: IDOR ---------------------------------------------------------------

@app.route("/ch7/profile")
def ch7():
    user_id = request.args.get("user_id", "104")
    try:
        user_id = int(user_id)
    except ValueError:
        user_id = 104
    profile = PROFILES.get(user_id)
    return render_template("ch7.html", user_id=user_id, profile=profile)


# --- ch8: SQL injection login bypass -----------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    success_flag = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Deliberately vulnerable: raw string concatenation into SQL query.
        query = (
            f"SELECT username FROM users WHERE username='{username}' "
            f"AND password='{password}'"
        )
        db = get_db()
        try:
            row = db.execute(query).fetchone()
        except sqlite3.Error as e:
            error = f"Database error: {e}"
            row = None
        if row:
            success_flag = FLAGS["ch8"]
        elif not error:
            error = "Invalid username or password."
    return render_template("login.html", error=error, flag=success_flag)


# --- ch9: reflected XSS -------------------------------------------------------

@app.route("/ch9/search")
def ch9():
    q = request.args.get("q", "")
    resp = make_response(render_template("ch9.html", q=q))
    resp.set_cookie("search_flag", FLAGS["ch9"])
    return resp


# --- dossier: fake redaction (black text on a black background) -------------

@app.route("/dossier")
def dossier():
    return render_template("dossier.html", flag=FLAGS["dossier"])


# --- ch10: path traversal (File Clerk) ---------------------------------------
# The "disk" is this dict. The route joins and normalises the path like naive
# real code would, then only looks the result up here, so nothing on the real
# filesystem is ever opened.

CLERK_ROOT = "/srv/clerk/public"
CLERK_FILES = {
    "/srv/clerk/public/welcome.txt": (
        "Welcome to File Clerk, TinkerCorp's document desk.\n"
        "Pick a file from the list to read it.\n"
    ),
    "/srv/clerk/public/canteen_menu.txt": (
        "Monday: dosa, sambar, coconut chutney\n"
        "Tuesday: appam and stew\n"
        "Wednesday: fish curry meals\n"
        "Thursday: chapati and kadala curry\n"
        "Friday: biryani (arrive early)\n"
    ),
    "/srv/clerk/public/changelog.txt": (
        "File Clerk v0.3\n"
        "- Files are served from /srv/clerk/public/\n"
        "- Moved the admin notes out of public/ into /srv/clerk/private/admin_notes.txt\n"
        "  so the clerk can no longer serve them. Safe now. Probably.\n"
    ),
    "/srv/clerk/private/admin_notes.txt": (
        "ADMIN NOTES - do not share\n"
        "Clerk joins the file name onto the folder without checking it. Fix later.\n"
        f"Audit token: {FLAGS['ch10']}\n"
    ),
    "/etc/hostname": "clerk-01\n",
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "clerk:x:1001:1001:File Clerk:/srv/clerk:/usr/sbin/nologin\n"
    ),
}
CLERK_PUBLIC = sorted(posixpath.basename(p) for p in CLERK_FILES if p.startswith(CLERK_ROOT + "/"))
MAX_CLERK_NAME = 256


@app.route("/ch10")
def ch10():
    return render_template("ch10.html", files=CLERK_PUBLIC, name=None, path=None, content=None)


@app.route("/ch10/download")
def ch10_download():
    name = request.args.get("file", "welcome.txt")[:MAX_CLERK_NAME]
    # Deliberately vulnerable: no check that the result stays inside CLERK_ROOT.
    path = posixpath.normpath(posixpath.join(CLERK_ROOT, name))
    content = CLERK_FILES.get(path)
    status = 200 if content is not None else 404
    return render_template("ch10.html", files=CLERK_PUBLIC, name=name, path=path, content=content), status


# --- ch11: weak JWT secret (Forged Badge) ------------------------------------
# HS256 badge token in a cookie. The secret is a word from wordlist.txt (the
# Crack the Hash download). Only HS256 is accepted, so "alg": "none" fails.

BADGE_SECRET = b"gubbrinmorwex99"
BADGE_MAX_LEN = 2048
VISITOR_CLAIMS = {"sub": "visitor-0412", "name": "Guest Visitor", "role": "visitor"}


def _b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _badge_sign(signing_input):
    return hmac.new(BADGE_SECRET, signing_input.encode(), hashlib.sha256).digest()


def issue_badge(claims):
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode())
    return f"{header}.{payload}.{_b64url_encode(_badge_sign(header + '.' + payload))}"


def read_badge(token):
    """Returns (claims, error). claims is None when the badge is not valid."""
    if not token:
        return None, None
    try:
        if len(token) > BADGE_MAX_LEN:
            raise ValueError
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            return None, "Badge rejected: this door only accepts HS256-signed badges."
        if not hmac.compare_digest(_badge_sign(header_b64 + "." + payload_b64), _b64url_decode(sig_b64)):
            return None, "Badge rejected: the signature does not match."
        claims = json.loads(_b64url_decode(payload_b64))
        if not isinstance(claims, dict):
            raise ValueError
        return claims, None
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None, "Badge rejected: that is not a badge token."


@app.route("/ch11")
def ch11():
    claims, error = read_badge(request.cookies.get("badge", ""))
    fresh = claims is None
    if fresh:
        claims = VISITOR_CLAIMS
    is_admin = claims.get("role") == "admin"
    resp = make_response(render_template(
        "ch11.html", name=str(claims.get("name", "?")), role=str(claims.get("role", "?")),
        error=error, flag=FLAGS["ch11"] if is_admin else None,
    ))
    if fresh:
        resp.set_cookie("badge", issue_badge(VISITOR_CLAIMS))
    return resp


# --- ch12: AES-ECB cut and paste (Cut & Paste) ------------------------------
# The profile cookie is "user=<name>&uid=<n>&role=guest", AES-128-ECB encrypted
# and hex encoded. ECB encrypts every 16-byte block on its own, so blocks from
# different cookies can be rearranged. The key is derived, not random, so all
# Gunicorn workers share it (this repository is public anyway).

ECB_KEY = hashlib.sha256(b"ch12-cut-and-paste:" + FLAGS["ch12"].encode()).digest()[:16]
ECB_BLOCK = 16
MAX_PROFILE_NAME = 64
MAX_PROFILE_COOKIE = 512  # hex characters


def _ecb(data, encrypt):
    cipher = Cipher(algorithms.AES(ECB_KEY), modes.ECB())
    op = cipher.encryptor() if encrypt else cipher.decryptor()
    return op.update(data) + op.finalize()


def profile_for(name):
    raw = name.replace("&", "").replace("=", "").encode()[:MAX_PROFILE_NAME]
    uid = 1000 + zlib.crc32(raw) % 9000
    plain = b"user=" + raw + b"&uid=%d&role=guest" % uid
    pad = ECB_BLOCK - len(plain) % ECB_BLOCK
    return _ecb(plain + bytes([pad]) * pad, True).hex()


def read_profile(cookie):
    """Returns a dict of the profile fields, or None if the cookie is not valid."""
    try:
        if not cookie or len(cookie) > MAX_PROFILE_COOKIE:
            return None
        data = bytes.fromhex(cookie)
        if not data or len(data) % ECB_BLOCK:
            return None
        plain = _ecb(data, False)
        pad = plain[-1]
        if not 1 <= pad <= ECB_BLOCK or plain[-pad:] != bytes([pad]) * pad:
            return None
        fields = {}
        for pair in plain[:-pad].decode("utf-8", errors="replace").split("&"):
            key, _, value = pair.partition("=")
            fields[key] = value
        return fields
    except ValueError:
        return None


@app.route("/ch12")
def ch12():
    cookie = request.cookies.get("profile", "")
    profile = read_profile(cookie)
    rejected = bool(cookie) and profile is None
    is_admin = bool(profile) and profile.get("role") == "admin"
    return render_template("ch12.html", profile=profile, rejected=rejected,
                           flag=FLAGS["ch12"] if is_admin else None)


@app.route("/ch12/register", methods=["POST"])
def ch12_register():
    name = request.form.get("name", "")
    if not name.replace("&", "").replace("=", "").strip():
        return render_template("ch12.html", profile=None, rejected=False, flag=None,
                               error="Pick a name first."), 400
    resp = redirect("/ch12")
    resp.set_cookie("profile", profile_for(name))
    return resp


# --- ch13: race condition (Double Spend) --------------------------------------
# Each browser gets its own wallet in a small SQLite file in /dev/shm (shared by
# all Gunicorn workers). Redeeming checks "already used?", then waits on a fake
# payment gateway, then credits and marks the voucher used: requests that arrive
# together all pass the check. The slow part is capped per worker so racing
# players cannot tie up every thread of the web app.

CH13_DB = os.environ.get("CH13_DB") or os.path.join(
    "/dev/shm" if os.path.isdir("/dev/shm") else tempfile.gettempdir(), "ch13_wallets.db")
VOUCHER_CODE = "WELCOME500"
VOUCHER_VALUE = 500
KEY_PRICE = 1000
GATEWAY_DELAY_SEC = 0.4
GATEWAY_SLOTS = threading.BoundedSemaphore(3)
WALLET_TTL_SEC = 6 * 3600
MAX_WALLETS = 20000


def ch13_db():
    conn = sqlite3.connect(CH13_DB, timeout=5, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_ch13():
    conn = ch13_db()
    conn.execute("CREATE TABLE IF NOT EXISTS wallets (id TEXT PRIMARY KEY, balance INTEGER NOT NULL,"
                 " redeemed INTEGER NOT NULL, created REAL NOT NULL)")
    conn.close()


init_ch13()


def new_wallet(conn):
    now = time.time()
    conn.execute("DELETE FROM wallets WHERE created < ?", (now - WALLET_TTL_SEC,))
    conn.execute("DELETE FROM wallets WHERE id IN (SELECT id FROM wallets ORDER BY created DESC LIMIT -1 OFFSET ?)",
                 (MAX_WALLETS - 1,))
    wallet = secrets.token_hex(8)
    conn.execute("INSERT INTO wallets VALUES (?, 0, 0, ?)", (wallet, now))
    return wallet


def ch13_page(conn, wallet, message=None, flag=None, status=200):
    row = conn.execute("SELECT balance, redeemed FROM wallets WHERE id = ?", (wallet,)).fetchone()
    resp = make_response(render_template("ch13.html", balance=row[0], redeemed=bool(row[1]), message=message,
                                         flag=flag, price=KEY_PRICE, value=VOUCHER_VALUE), status)
    resp.set_cookie("wallet", wallet)
    return resp


def current_wallet(conn):
    wallet = request.cookies.get("wallet", "")
    if len(wallet) == 16 and conn.execute("SELECT 1 FROM wallets WHERE id = ?", (wallet,)).fetchone():
        return wallet
    return new_wallet(conn)


@app.route("/ch13")
def ch13():
    conn = ch13_db()
    try:
        return ch13_page(conn, current_wallet(conn))
    finally:
        conn.close()


@app.route("/ch13/redeem", methods=["POST"])
def ch13_redeem():
    conn = ch13_db()
    try:
        wallet = current_wallet(conn)
        if request.form.get("code", "").strip().upper() != VOUCHER_CODE:
            return ch13_page(conn, wallet, "That voucher code does not exist.")
        used = conn.execute("SELECT redeemed FROM wallets WHERE id = ?", (wallet,)).fetchone()[0]
        if used:
            return ch13_page(conn, wallet, "This wallet already used its welcome voucher.")
        # Deliberately vulnerable: nothing stops a second request between the
        # check above and the update below.
        if not GATEWAY_SLOTS.acquire(timeout=3):
            return ch13_page(conn, wallet, "Payment gateway busy, try again.", status=503)
        try:
            time.sleep(GATEWAY_DELAY_SEC)
        finally:
            GATEWAY_SLOTS.release()
        conn.execute("UPDATE wallets SET balance = balance + ?, redeemed = 1 WHERE id = ?", (VOUCHER_VALUE, wallet))
        return ch13_page(conn, wallet, f"Voucher accepted: +{VOUCHER_VALUE}.")
    finally:
        conn.close()


@app.route("/ch13/buy", methods=["POST"])
def ch13_buy():
    conn = ch13_db()
    try:
        wallet = current_wallet(conn)
        bought = conn.execute("UPDATE wallets SET balance = balance - ? WHERE id = ? AND balance >= ?",
                              (KEY_PRICE, wallet, KEY_PRICE)).rowcount == 1
        if not bought:
            return ch13_page(conn, wallet, "Not enough money for the server room key.")
        return ch13_page(conn, wallet, "Purchase complete.", flag=FLAGS["ch13"])
    finally:
        conn.close()


@app.route("/ch13/reset", methods=["POST"])
def ch13_reset():
    conn = ch13_db()
    try:
        return ch13_page(conn, new_wallet(conn), "New wallet opened.")
    finally:
        conn.close()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
