"""
TinkerHub CTF - Operations file generator (Set 1 and Set 2).

Builds every file served by the Operations targets, deterministically:
  fileshare/files/*          -> the corp-fileshare (nc) drops
  intranet/static/photos/*   -> employee profile photos (one carries EXIF)
  intranet/admin_files/*     -> admin-only downloads (Set 2, Op 3)
  ops/rootfs/, ops/build/    -> the read-only ops server image (Set 2)

Organizer-only. Needs Pillow (same build-time dep as the stego round). Nothing
is needed at event runtime; these are static files. Rerunning gives identical
output.

    python3 corp/generate_corp.py
"""
import base64
import codecs
import os

from PIL import Image

BASE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(BASE, "fileshare", "files")
PHOTOS = os.path.join(BASE, "intranet", "static", "photos")

# ---- Flags discoverable inside these targets (stage flags) ----------------
FLAG_DEAD_DROP = "flag{d34d_dr0p_r0t_47}"          # Op1 S2, in the decoded message
FLAG_REDACTION = "flag{r3d4ct10n_str1k3s_ag41n}"   # Op1 S3, in the fake redaction
FLAG_EXIF = "flag{3x1f_s3lf13_l34ks}"              # Op2 S2, in the photo EXIF

LOGIN_PATH = "/staff-portal-login"
ARJUN_USER = "arjun.menon"
ARJUN_TEMP_PW = "Helpdesk-Temp-4471"


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text if text.endswith("\n") else text + "\n")
    print(f"wrote {os.path.relpath(path, BASE)}")


# ---- Op1 S2: the dead drop (ROT13, then Base64) ---------------------------
# Players RETR weather_report.txt, recognise Base64, then ROT13 (same skill as
# the Agent's Cipher prerequisite). The order matters: Base64 first.

DEAD_DROP = f"""\
Mira - it's your insider. Writing fast, the cleaner is doing her rounds.

Your way in is a new recruit: Divya Nair, employee number 2047. She started
Monday. Like every new starter, she has not changed her first-day password,
and she will not for weeks. Read the IT onboarding note on this same share -
it spells out exactly how those passwords are built.

Usernames here are firstname.lastname, all lowercase. Hers is divya.nair.

Get in as Divya and act bored. A junior designer who complains about meetings
is invisible. That is the whole tradecraft.

Channel check, so you know this drop is really mine: {FLAG_DEAD_DROP}

Also, the canteen biryani is a trap. Looks incredible. Ask yourself why a
gadget company has an award-winning biryani. Do not eat the biryani.

- your insider
"""


def make_dead_drop():
    rotated = codecs.encode(DEAD_DROP, "rot13")
    packed = base64.b64encode(rotated.encode()).decode()
    wrapped = "\n".join(packed[i:i + 64] for i in range(0, len(packed), 64))
    write(os.path.join(FILES, "weather_report.txt"), wrapped)


# ---- Op1 S3: onboarding note (the password scheme) ------------------------

ONBOARDING = """\
TinkerCorp IT - New Starter Onboarding (INTERNAL)
=================================================

Welcome to TinkerCorp! A few things from IT so you can log in on day one.

1. USERNAME
   Your username is your firstname.lastname, all lowercase.
   Example: Priya Thomas -> priya.thomas

2. FIRST-DAY PASSWORD
   Your temporary password is the word Tinker, then an @ sign, then your
   employee number. So employee 1234 starts with:  Tinker@1234

   PLEASE change it on day one. Nobody does. We know. We can see. We have
   a spreadsheet of who hasn't and it is most of you.

3. THE STAFF PORTAL
   Log in at the staff portal to see your profile, payslips and helpdesk
   tickets. (Facilities keeps moving the portal link off the home page
   "for security". The address still works if you know it.)

4. HELPDESK
   Raise a ticket in the portal for anything IT. Reset requests, laptop
   swaps, "my mouse is haunted", all of it.

- TinkerCorp IT. We have not slept since 2019.
"""


def make_onboarding():
    write(os.path.join(FILES, "IT_onboarding.txt"), ONBOARDING)


# ---- Op1 S3: dossier with ONE fake CSS redaction (login path + flag) ------
# Real redactions are literal block characters (nothing to recover). The one
# fake bar is black text on a black background: selecting it, copying it, or
# viewing source reveals the login path and the stage flag.

BLOCK = "█"


def make_dossier():
    real = BLOCK * 14
    fake = f"Portal: {LOGIN_PATH} &mdash; note from audit: {FLAG_REDACTION}"
    html = f"""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TinkerCorp Security Dossier TC-SEC-0931</title>
<style>
  body {{ font-family: "Courier New", monospace; background:#e9e4d4; color:#1c1c1c;
         max-width:720px; margin:40px auto; padding:0 16px; }}
  .sheet {{ background:#f7f3e4; border:1px solid #b9b19a; padding:28px 34px;
            box-shadow:3px 3px 0 #cac2a7; }}
  .stamp {{ display:inline-block; border:3px solid #a3201c; color:#a3201c;
            font-weight:bold; letter-spacing:3px; padding:2px 10px;
            transform:rotate(-3deg); }}
  h1 {{ font-size:20px; margin:16px 0 4px; }}
  h2 {{ font-size:15px; border-bottom:1px dashed #897f63; margin-top:22px; }}
  .redact {{ background:#000; color:#000; padding:0 2px; }}
  ::selection {{ background:#f2c14e; color:#111; }}
  .foot {{ margin-top:24px; font-size:12px; color:#555;
           border-top:1px solid #b9b19a; padding-top:8px; }}
</style>
</head>
<body>
<div class="sheet">
  <span class="stamp">CLASSIFIED</span>
  <h1>Security Dossier TC-SEC-0931 &middot; TinkerCorp Ltd.</h1>
  <p>Distribution: <span class="redact">{real}</span> only. Copy 2 of 4.</p>

  <h2>1. Site access</h2>
  <p>Main building badge zone: <span class="redact">{real}</span>.
     Server room (level B2): <span class="redact">{real}</span>.</p>

  <h2>2. Staff portal</h2>
  <p>The staff portal login was moved off the public home page. Internal
     reference for the current address:
     <span class="redact">{fake}</span></p>

  <h2>3. Outstanding risks</h2>
  <p>Default passwords for new starters: <span class="redact">{real}</span>.
     Shared drive anonymous access: <span class="redact">{real}</span>.</p>

  <div class="foot">
    Redaction log: 6 redactions applied by Records (text removed, replaced
    with blocks). 1 redaction in section 2 applied by a contractor with the
    "black highlighter" tool. Records to review before release. Records did
    not review before release.
  </div>
</div>
</body>
</html>
"""
    write(os.path.join(FILES, "security_dossier.html"), html)


# ---- Noise and easter eggs ------------------------------------------------

NOISE = {
"README.txt": """\
TinkerCorp Shared Drive - New Starter Welcome Kit
-------------------------------------------------
Help yourself to anything in here. Onboarding note, canteen menu, parking
rules, the usual. If something is missing, raise a helpdesk ticket and wait
the traditional three to five business weeks.
""",
"canteen_menu.txt": """\
TINKERCORP CANTEEN - THIS WEEK
Mon: Veg thali, fish curry meals, chicken biryani (AWARD WINNING)
Tue: Dosa bar, sambar, the biryani again
Wed: "Fusion day" (do not ask)
Thu: Veg thali, beef fry, biryani
Fri: Surprise. It is biryani. It is always biryani.
Note from management: stop asking what is in the biryani.
""",
"chat_log.txt": """\
#facilities-banter (exported)
[08:14] t.edathil: who put a SECOND padlock on the coffee machine
[08:15] l.fenwick: not me. legal does not endorse the coffee machine
[08:16] t.edathil: the machine owes me 40 rupees and a working Tuesday
[08:19] s.thampi: the machine is winning. accept it
[08:21] t.edathil: i will not accept it. this is my roman empire
[09:02] l.fenwick: please stop naming the coffee machine in writing
""",
"facilities_memo.txt": """\
MEMO - Facilities & Special Projects
From: the office of the Director (do not reply-all, DEEPAK)
Re: project submissions

All plans for Special Projects must be submitted in TRIPLICATE. Yes, even
the evil ones. ESPECIALLY the evil ones. One copy for Records, one for the
Director, one to be dramatically set on fire at the quarterly meeting.

Unlabelled plans will be returned. Villainy requires paperwork.
""",
"parking_policy.txt": """\
TinkerCorp Parking Policy v9
- Levels P1-P2: staff. P3: "visitors" (nobody).
- The spot by the pillar is cursed. Three bumpers this year. Avoid.
- EV chargers: two, both broken, ticket #3301 open since March.
- Do not park in the Director's spot. The Director does not drive. Do not.
""",
"holiday_calendar.txt": """\
TinkerCorp Holidays (remaining)
- Onam: office closed, canteen open (biryani, obviously)
- Diwali: half day, fireworks banned on-site since The Incident
- Christmas: skeleton crew, actual skeleton costume optional
- Year end: "mandatory fun" offsite, attendance mandatory, fun optional
""",
"printer_troubleshooting.txt": """\
PRINTER FAQ (3rd floor)
Q: Printer says PC LOAD LETTER.
A: Nobody knows. Nobody has ever known.
Q: It is making the noise again.
A: Back away slowly. Raise a ticket. Do not make eye contact.
Q: Can I print in colour?
A: No. You will never print in colour. Stop dreaming.
""",
}


def make_noise():
    for name, text in NOISE.items():
        write(os.path.join(FILES, name), text)


# ---- Op2 S2: employee profile photos (one carries the EXIF leak) ----------

def make_photos():
    # Plain photos for most staff (deterministic solid tiles, tiny files).
    tints = {
        2042: (120, 90, 90), 2043: (90, 120, 90), 2044: (90, 90, 130),
        2045: (120, 120, 90), 2046: (120, 90, 120), 2047: (90, 120, 120),
        2048: (110, 110, 110), 2049: (130, 110, 90), 2050: (90, 110, 130),
    }
    for emp_id, tint in tints.items():
        img = Image.new("RGB", (480, 480), tint)
        img.save(os.path.join(PHOTOS, f"{emp_id}.jpg"), "JPEG", quality=70)

    # Arjun (2041): the careless selfie. EXIF UserComment leaks the ticket.
    img = Image.new("RGB", (640, 480), (64, 78, 104))
    exif = Image.Exif()
    exif[0x010e] = "first day with the new laptop! finally"      # ImageDescription
    exif[0x013b] = ARJUN_USER                                    # Artist
    exif[0x9286] = (
        b"ASCII\x00\x00\x00"
        + (f"note to self: temp creds are in helpdesk ticket #4471 until IT "
           f"resets them. {FLAG_EXIF}").encode()
    )
    img.save(os.path.join(PHOTOS, "2041.jpg"), "JPEG", quality=70, exif=exif)
    print("wrote intranet/static/photos/2041.jpg (with EXIF)")


import sys  # noqa: E402

sys.dont_write_bytecode = True  # keep corp/ free of __pycache__
from set2 import make_set2  # noqa: E402  (Set 2 lives in its own module)


if __name__ == "__main__":
    for d in (FILES, PHOTOS):
        os.makedirs(d, exist_ok=True)
    make_dead_drop()
    make_onboarding()
    make_dossier()
    make_noise()
    make_photos()
    make_set2(write)
