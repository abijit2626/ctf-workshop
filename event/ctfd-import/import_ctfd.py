"""
Idempotent CTFd setup & challenge importer for TinkerHub CTF.

Initializes a fresh CTFd instance (or logs into an existing one), prompts for
the admin password (and optional test player account password), imports all
24 challenges, flags, tiered hints, and files from challenges.yml, plus the
Operations story campaign from operations.yml (one challenge per stage,
unlocking in order, so the scoreboard and admin panel show campaign progress),
with <SERVER_IP> and the public links substituted. Re-running re-syncs existing
challenges (description, points, category, flag, hint text/cost, unlock order).

Usage:
    python3 ctfd-import/import_ctfd.py [server_ip] [ctfd_url]
"""
import getpass
import http.cookiejar
import json
import mimetypes
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import yaml

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHALLENGES_YML = os.path.join(BASE_DIR, "ctfd-import", "challenges.yml")
OPERATIONS_YML = os.path.join(BASE_DIR, "ctfd-import", "operations.yml")

# Points for the Operations campaign in CTFd.
STAGE_VALUE = 100
FINAL_VALUE = 150
DEBRIEF_VALUE = 10
STEGO_DIR = os.path.join(BASE_DIR, "webapp", "static", "challenges")

ADMIN_USER = "admin"
ADMIN_EMAIL = "admin@tinkercorp.lab"

PLAYER_USER = "player"
PLAYER_EMAIL = "player@tinkercorp.lab"


def ask_password(prompt, confirm=False, allow_empty=False):
    while True:
        pw = getpass.getpass(prompt)
        if not pw:
            if allow_empty:
                return ""
            print("Password cannot be empty.")
        elif confirm and getpass.getpass("Confirm password: ") != pw:
            print("Passwords do not match, try again.")
        else:
            return pw


class CTFdClient:
    """Minimal stdlib HTTP client for CTFd web setup and /api/v1 endpoints."""

    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )
        self.csrf_nonce = None

    def request(self, method, path, data=None, headers=None):
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=headers or {}, method=method
        )
        try:
            with self.opener.open(req, timeout=15) as resp:
                return resp.geturl(), resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"{method} {path} -> HTTP {e.code}: {body}") from e

    def wait_ready(self, timeout=90):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                self.request("GET", "/")
                return
            except Exception:
                time.sleep(1)
        raise RuntimeError(f"CTFd at {self.base_url} did not become ready within {timeout}s")

    @staticmethod
    def _extract_form_nonce(html):
        patterns = [
            r'<input[^>]*name=["\']nonce["\'][^>]*value=["\']([^"\']+)["\']',
            r'<input[^>]*value=["\']([^"\']+)["\'][^>]*name=["\']nonce["\']',
            r'csrfNonce["\']?\s*:\s*["\']([0-9a-fA-F]+)["\']',
        ]
        for pat in patterns:
            m = re.search(pat, html)
            if m:
                return m.group(1)
        raise RuntimeError("Could not find CSRF nonce in CTFd HTML")

    @staticmethod
    def _extract_default_theme(html):
        m = re.search(r'<option[^>]*selected[^>]*value=["\']([^"\']+)["\']', html)
        if m:
            return m.group(1)
        m = re.search(r'<select[^>]*name=["\']ctf_theme["\'][^>]*>.*?<option[^>]*value=["\']([^"\']+)["\']', html, re.S)
        return m.group(1) if m else "core"

    def setup_or_login(self):
        final_url, html = self.request("GET", "/setup")
        if final_url.rstrip("/").endswith("/setup"):
            admin_pass = ask_password("Set CTFd admin password: ", confirm=True)
            nonce = self._extract_form_nonce(html)
            theme = self._extract_default_theme(html)
            form = urllib.parse.urlencode({
                "ctf_name": "TinkerHub CTF",
                "ctf_description": "TinkerHub CTF - practice challenges plus the Operations story campaign",
                "user_mode": "users",
                "name": ADMIN_USER,
                "email": ADMIN_EMAIL,
                "password": admin_pass,
                "ctf_theme": theme,
                "challenge_visibility": "private",
                "account_visibility": "public",
                "score_visibility": "public",
                "registration_visibility": "public",
                "nonce": nonce,
                "_submit": "Finish",
            }).encode("utf-8")
            self.request("POST", "/setup", data=form)
            print("Initialized fresh CTFd instance.")
            admin_url, admin_html = self.request("GET", "/admin")
            if "/login" in admin_url:
                raise RuntimeError("CTFd setup finished, but admin session redirected to /login.")
        else:
            admin_url = "/login"
            admin_html = ""
            for attempt in range(3):
                admin_user = input(f"CTFd admin username [{ADMIN_USER}]: ").strip() or ADMIN_USER
                admin_pass = ask_password("CTFd admin password: ")
                _, login_html = self.request("GET", "/login")
                nonce = self._extract_form_nonce(login_html)
                form = urllib.parse.urlencode({
                    "name": admin_user,
                    "password": admin_pass,
                    "nonce": nonce,
                    "_submit": "Submit",
                }).encode("utf-8")
                self.request("POST", "/login", data=form)
                admin_url, admin_html = self.request("GET", "/admin")
                if "/login" not in admin_url:
                    print("Logged into existing CTFd instance.")
                    break
                print("Admin login failed (wrong username/password or not an admin). Try again.")
            else:
                raise RuntimeError("CTFd admin login failed after 3 attempts.")

        m = re.search(r'csrfNonce["\']?\s*:\s*["\']([0-9a-fA-F]+)["\']', admin_html)
        if not m:
            raise RuntimeError("Could not extract admin csrfNonce (admin login may have failed)")
        self.csrf_nonce = m.group(1)

    def api_json(self, method, path, payload=None):
        headers = {"CSRF-Token": self.csrf_nonce}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        final_url, raw = self.request(method, path, data=data, headers=headers)
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as e:
            raise RuntimeError(f"Expected JSON from {method} {path} (got {final_url})") from e
        if not parsed.get("success", True):
            raise RuntimeError(f"CTFd API error on {method} {path}: {raw}")
        return parsed

    def upload_file(self, chal_id, filepath):
        boundary = f"----ctfd-{uuid.uuid4().hex}"
        filename = os.path.basename(filepath)
        ctype = mimetypes.guess_type(filepath)[0] or "application/octet-stream"
        with open(filepath, "rb") as f:
            file_bytes = f.read()

        parts = []
        for name, val in (
            ("challenge_id", str(chal_id)),
            ("type", "challenge"),
            ("nonce", self.csrf_nonce),
        ):
            parts.append(
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                f"{val}\r\n".encode("utf-8")
            )
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: {ctype}\r\n\r\n".encode("utf-8")
            + file_bytes
            + b"\r\n"
        )
        parts.append(f"--{boundary}--\r\n".encode("utf-8"))
        body = b"".join(parts)

        headers = {
            "CSRF-Token": self.csrf_nonce,
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        }
        _, raw = self.request("POST", "/api/v1/files", data=body, headers=headers)
        parsed = json.loads(raw)
        if not parsed.get("success", True):
            raise RuntimeError(f"File upload failed for {filename}: {raw}")
        return parsed


def sync_flag(client, chal_id, flag, data=""):
    """Make the challenge's static flag exactly `flag` (challenges.yml is the source of truth).

    `data` is CTFd's flag option ("" = exact match, "case_insensitive").
    Returns True when anything changed. Stale static flags are deleted so a flag that was
    rotated in challenges.yml (e.g. after a git pull) stops being accepted.
    """
    flags = client.api_json("GET", f"/api/v1/challenges/{chal_id}/flags")["data"]
    static = [f for f in flags if f.get("type") == "static"]
    keep = next((f for f in static if f.get("content") == flag), None)
    changed = False
    if keep is None:
        if static:
            client.api_json(
                "PATCH",
                f"/api/v1/flags/{static[0]['id']}",
                {"challenge_id": chal_id, "content": flag, "type": "static", "data": data},
            )
            keep = static[0]
        else:
            client.api_json(
                "POST",
                "/api/v1/flags",
                {"challenge_id": chal_id, "content": flag, "type": "static", "data": data},
            )
        changed = True
    elif (keep.get("data") or "") != data:
        client.api_json(
            "PATCH",
            f"/api/v1/flags/{keep['id']}",
            {"challenge_id": chal_id, "content": flag, "type": "static", "data": data},
        )
        changed = True
    for stale in static:
        if keep is not None and stale["id"] == keep["id"]:
            continue
        client.api_json("DELETE", f"/api/v1/flags/{stale['id']}")
        changed = True
    return changed


def sync_hints(client, chal_id, hints):
    """Align hint text/cost with challenges.yml by position. Returns (changed, leftover).

    Hints missing in CTFd are created and differing ones are patched. Extra hints are never
    deleted: removing one would also remove players' unlock records (and refund their points).
    """
    wanted = [(h["content"].strip(), int(h["cost"])) for h in hints]
    listed = client.api_json("GET", f"/api/v1/hints?challenge_id={chal_id}")["data"]
    current = sorted(listed, key=lambda h: h["id"])
    changed = 0
    for i, (content, cost) in enumerate(wanted):
        if i >= len(current):
            client.api_json(
                "POST",
                "/api/v1/hints",
                {"challenge_id": chal_id, "content": content, "cost": cost},
            )
            changed += 1
            continue
        hint_id = current[i]["id"]
        # ?preview=true: without it CTFd 3.8 leaves `content` out of an admin's
        # hint read, so every hint looked changed and was re-patched on each run.
        detail = client.api_json("GET", f"/api/v1/hints/{hint_id}?preview=true")["data"]
        have_cost = detail.get("cost")
        if (detail.get("content") or "").strip() != content or have_cost is None or int(have_cost) != cost:
            client.api_json(
                "PATCH",
                f"/api/v1/hints/{hint_id}",
                {"challenge_id": chal_id, "content": content, "cost": cost},
            )
            changed += 1
    return changed, max(0, len(current) - len(wanted))


def render_description(raw_desc, server_ip, portal_url=None, shell_url=None,
                       intranet_url=None, nightingale_url=None):
    desc = raw_desc
    if portal_url:
        desc = desc.replace("http://<SERVER_IP>:5000", portal_url.rstrip("/"))
    if intranet_url:
        desc = desc.replace("http://<SERVER_IP>:10080", intranet_url.rstrip("/"))
    if nightingale_url:
        desc = desc.replace("http://<SERVER_IP>:10090", nightingale_url.rstrip("/"))
    if shell_url:
        desc = desc.replace("http://<SERVER_IP>:7681/shell/", shell_url.rstrip("/") + "/")
    return desc.replace("<SERVER_IP>", server_ip).strip()


def _para(text):
    return " ".join(str(text).split())


def build_operation_challenges(doc):
    """Flatten operations.yml into challenge dicts in the challenges.yml shape.

    Every stage becomes one challenge in its Operation's category. Each one
    requires the one before it (`requires`), so stages unlock strictly in
    order. A stage's fragment is shown at the top of the challenge it unlocks;
    the last fragment of a set goes on that set's final. A set's final takes
    the recovered phrase (any capitals) and unlocks a debrief with the ending.
    The next set's first stage requires the previous set's final.
    """
    out = []
    prev_title = None
    op_no = 0
    for set_no, st in enumerate(doc["sets"], 1):
        if st.get("status", "live") != "live":
            continue
        fragment = None
        last_category = None
        for op in st["operations"]:
            op_no += 1
            category = f"Op {op_no}: {op['name']}"
            last_category = category
            stages = op["stages"]
            for i, stage in enumerate(stages, 1):
                title = f"Op {op_no}.{i} {stage['title']}"
                parts = []
                if fragment:
                    parts.append(f"**Fragment recovered:** `{fragment}`")
                if i == 1:
                    parts.append(
                        f"**{op['codename']}** | Set {set_no} \"{st['name']}\" | "
                        f"about {op.get('est_minutes', 45)} minutes"
                    )
                    parts.append(_para(op["briefing"]))
                    parts.append("**Target:** " + _para(op["target"]))
                    if op.get("skills"):
                        parts.append("Practice first: " + ", ".join(op["skills"]) + ".")
                    parts.append(
                        "Browser terminal: [Open your CLI workspace](http://<SERVER_IP>:7681/shell/)"
                    )
                parts.append(f"**Stage {i} of {len(stages)}.** " + _para(stage["description"]))
                out.append({
                    "title": title,
                    "category": category,
                    "value": STAGE_VALUE,
                    "flag": stage["flag"],
                    "hints": stage.get("hints", []),
                    "description": "\n\n".join(parts),
                    "requires": prev_title,
                })
                prev_title = title
                fragment = stage.get("fragment")

        final = st["final"]
        final_title = f"Set {set_no} final: {st['name']}"
        parts = []
        if fragment:
            parts.append(f"**Fragment recovered:** `{fragment}`")
        parts.append(
            "You now hold every fragment of this set. Each one was printed at "
            "the top of the stage that unlocked after the stage that revealed it."
        )
        parts.append(_para(final["prompt"]) + " Capitals do not matter.")
        out.append({
            "title": final_title,
            "category": last_category,
            "value": FINAL_VALUE,
            "flag": final["answer"],
            "flag_data": "case_insensitive",
            "hints": [],
            "description": "\n\n".join(parts),
            "requires": prev_title,
        })
        ending = "\n\n".join(_para(line) for line in str(final["ending_body"]).splitlines() if line.strip())
        out.append({
            "title": f"Set {set_no} debrief: {final['ending_title'].title()}",
            "category": last_category,
            "value": DEBRIEF_VALUE,
            "flag": final["flag"],
            "hints": [],
            "description": (
                f"**{final['ending_title']}**\n\n{ending}\n\n"
                f"Your mission badge: `{final['flag']}`. Submit it to close the case."
            ),
            "requires": final_title,
        })
        prev_title = final_title
    return out


def main():
    server_ip = sys.argv[1] if len(sys.argv) > 1 else "localhost"
    ctfd_url = sys.argv[2] if len(sys.argv) > 2 else "http://localhost:8000"
    portal_url = os.environ.get("PORTAL_PUBLIC_URL", "").strip() or None
    ctfd_public_url = os.environ.get("CTFD_PUBLIC_URL", "").strip() or None
    shell_url = os.environ.get("SHELL_PUBLIC_URL", "").strip() or (
        f"{ctfd_public_url.rstrip('/')}/shell/" if ctfd_public_url else None
    )
    intranet_url = os.environ.get("INTRANET_PUBLIC_URL", "").strip() or None
    nightingale_url = os.environ.get("NIGHTINGALE_PUBLIC_URL", "").strip() or None

    with open(CHALLENGES_YML, "r", encoding="utf-8") as f:
        challenges = yaml.safe_load(f)["challenges"]
    with open(OPERATIONS_YML, "r", encoding="utf-8") as f:
        challenges += build_operation_challenges(yaml.safe_load(f))
    titles = [c["title"] for c in challenges]
    dupes = sorted({t for t in titles if titles.count(t) > 1})
    if dupes:
        raise RuntimeError(f"Duplicate challenge titles: {dupes}")

    client = CTFdClient(ctfd_url)
    client.wait_ready()
    client.setup_or_login()

    existing = {
        c["name"]: c["id"] for c in client.api_json("GET", "/api/v1/challenges?view=admin")["data"]
    }

    imported = 0
    updated = 0
    files_uploaded = 0
    flags_synced = 0
    hints_synced = 0

    for ch in challenges:
        title = ch["title"]
        desc = render_description(
            ch["description"], server_ip, portal_url=portal_url, shell_url=shell_url,
            intranet_url=intranet_url, nightingale_url=nightingale_url,
        )
        hints = [
            dict(h, content=render_description(
                h["content"], server_ip, portal_url=portal_url, shell_url=shell_url,
                intranet_url=intranet_url, nightingale_url=nightingale_url,
            ))
            for h in ch.get("hints", [])
        ]
        if title in existing:
            chal_id = existing[title]
            client.api_json(
                "PATCH",
                f"/api/v1/challenges/{chal_id}",
                {"description": desc, "value": ch["value"], "category": ch["category"]},
            )
            if sync_flag(client, chal_id, ch["flag"], ch.get("flag_data", "")):
                flags_synced += 1
            hints_changed, hints_extra = sync_hints(client, chal_id, hints)
            hints_synced += hints_changed
            if hints_extra:
                print(
                    f"Warning: '{title}' has {hints_extra} more hint(s) in CTFd than in "
                    "challenges.yml; left in place (delete them in the admin UI if unwanted)."
                )
            needed = re.findall(r"File:\s*`([^`]+)`", ch["description"])
            if needed:
                attached = {
                    os.path.basename(f.get("location", ""))
                    for f in client.api_json("GET", f"/api/v1/challenges/{chal_id}/files")["data"]
                }
                for fname in needed:
                    if fname not in attached:
                        fpath = os.path.join(STEGO_DIR, fname)
                        if os.path.isfile(fpath):
                            client.upload_file(chal_id, fpath)
                            files_uploaded += 1
            updated += 1
            continue

        created = client.api_json(
            "POST",
            "/api/v1/challenges",
            {
                "name": title,
                "category": ch["category"],
                "description": desc,
                "value": ch["value"],
                "state": "visible",
                "type": "standard",
            },
        )["data"]
        chal_id = created["id"]

        client.api_json(
            "POST",
            "/api/v1/flags",
            {
                "challenge_id": chal_id,
                "content": ch["flag"],
                "type": "static",
                "data": ch.get("flag_data", ""),
            },
        )

        for hint in hints:
            client.api_json(
                "POST",
                "/api/v1/hints",
                {
                    "challenge_id": chal_id,
                    "content": hint["content"].strip(),
                    "cost": hint["cost"],
                },
            )

        for fname in re.findall(r"File:\s*`([^`]+)`", ch["description"]):
            fpath = os.path.join(STEGO_DIR, fname)
            if os.path.isfile(fpath):
                client.upload_file(chal_id, fpath)
                files_uploaded += 1

        existing[title] = chal_id
        imported += 1

    # Unlock order for the Operations stages, re-applied on every run so CTFd
    # follows operations.yml. anonymize=True shows a locked stage as "???".
    locked = 0
    for ch in challenges:
        req = ch.get("requires")
        requirements = (
            {"prerequisites": [existing[req]], "anonymize": True} if req else {"prerequisites": []}
        )
        client.api_json(
            "PATCH", f"/api/v1/challenges/{existing[ch['title']]}", {"requirements": requirements}
        )
        locked += bool(req)

    users = client.api_json("GET", "/api/v1/users")["data"]
    if any(u["name"] == PLAYER_USER for u in users):
        player_status = "already existed"
    else:
        player_pass = ask_password(
            f"Set password for optional test '{PLAYER_USER}' account (leave blank to skip): ",
            confirm=True,
            allow_empty=True,
        )
        if player_pass:
            client.api_json(
                "POST",
                "/api/v1/users",
                {
                    "name": PLAYER_USER,
                    "email": PLAYER_EMAIL,
                    "password": player_pass,
                    "type": "user",
                    "verified": True,
                    "hidden": False,
                    "banned": False,
                },
            )
            player_status = "created"
        else:
            player_status = "skipped"

    print(
        f"Summary: imported={imported}, updated={updated}, locked_in_order={locked}, "
        f"flags_synced={flags_synced}, hints_synced={hints_synced}, "
        f"files_uploaded={files_uploaded}, player_account={player_status}"
    )


if __name__ == "__main__":
    main()
