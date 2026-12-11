"""
TinkerHub CTF - Operations Set 1 target: TinkerCorp staff intranet.

A deliberately vulnerable Flask app, in the same spirit as webapp/ but used by
the Operations storyline. Offline, stdlib + Flask only.

Chain (Op 1 side door, then Op 2 escalation):
  * home page has no login link; robots.txt + a source comment reveal it
  * only Divya's unchanged first-day password works          (Op1 side door)
  * /api/employees/<id> has no ownership check  -> find the admin   (Op2 S1)
  * the admin's profile photo leaks a ticket number in EXIF         (Op2 S2)
  * helpdesk search is SQL-injectable -> read that ticket           (Op2 S3)
  * the ticket's temp password logs you in as the admin            (Op2 S4)

Flags are embedded where players discover them. The board checks flags and
reveals story fragments; this app never prints a fragment.
"""
import os
import secrets
import sqlite3

from flask import (Flask, abort, g, redirect, render_template, request,
                   send_from_directory, session, url_for)

LOGIN_PATH = "/staff-portal-login"
PHOTOS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "photos")
ADMIN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin_files")
ADMIN_DOWNLOADS = ("ops_gateway.log", "ops_vault_export.txt")

FLAG_IDOR = "flag{1d0r_f1nds_th3_adm1n}"            # Op2 S1 (in Arjun's record)
FLAG_SQLI = "flag{sql1_r34ds_4ll_t1ck3ts}"         # Op2 S3 (in ticket #4471)
FLAG_SIDE_DOOR = "flag{s1d3_d00r_w1d3_0p3n}"       # Op1 S4 (Divya logs in)
FLAG_ADMIN = "flag{n1ght_sh1ft_cl0ck3d_0ut}"       # Op2 S4 (Arjun logs in)

ARJUN_TEMP_PW = "Helpdesk-Temp-4471"

app = Flask(__name__)
app.config["SESSION_COOKIE_NAME"] = "intranet_session"
app.secret_key = os.environ.get("INTRANET_SECRET_KEY") or secrets.token_hex(32)

# Logins that work. Every other employee "changed their password", so their
# default Tinker@<id> is rejected; only Divya's default still works.
ACCOUNTS = {
    "divya.nair": {"password": "Tinker@2047", "id": 2047, "role": "designer"},
    "arjun.menon": {"password": ARJUN_TEMP_PW, "id": 2041, "role": "admin"},
}

EMPLOYEES = {
    2041: {"username": "arjun.menon", "name": "Arjun Menon", "title": "IT Administrator",
           "dept": "IT", "note": ("Keeper of all the passwords. I store everything in one "
                                   "place so I never lose it (my profile photo). " + FLAG_IDOR)},
    2042: {"username": "rhea.castellino", "name": "Rhea Castellino", "title": "Accountant",
           "dept": "Finance", "note": "Reconciling the biryani budget. It is enormous."},
    2043: {"username": "vikram.pillai", "name": "Vikram Pillai", "title": "Sales Lead",
           "dept": "Sales", "note": "Closing Q4. Do not transfer me to the printer again."},
    2044: {"username": "deepa.varma", "name": "Deepa Varma", "title": "HR Partner",
           "dept": "HR", "note": "Please complete your onboarding. Yes, you."},
    2045: {"username": "sanjay.thampi", "name": "Sanjay Thampi", "title": "Logistics",
           "dept": "Logistics", "note": "The loading dock camera has been 'down' since Tuesday."},
    2046: {"username": "nadia.oommen", "name": "Nadia Oommen", "title": "Design Lead",
           "dept": "Design", "note": "Divya, your mockups are good. Stop apologising for them."},
    2047: {"username": "divya.nair", "name": "Divya Nair", "title": "Junior Designer",
           "dept": "Design", "note": "New here! Still finding the good coffee machine."},
    2048: {"username": "thomas.edathil", "name": "Thomas Edathil", "title": "Facilities",
           "dept": "Facilities", "note": "The coffee machine and I have unfinished business."},
    2049: {"username": "lila.fenwick", "name": "Lila Fenwick", "title": "Counsel",
           "dept": "Legal", "note": "Legal does not endorse the coffee machine."},
    2050: {"username": "gopal.raman", "name": "Gopal Raman", "title": "Marketing",
           "dept": "Marketing", "note": "Rebranding the biryani as a 'flagship experience'."},
}

DB_PATH = "file:intranet-tickets?mode=memory&cache=shared"
_keepalive = sqlite3.connect(DB_PATH, uri=True)  # keep the in-memory db alive


def init_db():
    conn = sqlite3.connect(DB_PATH, uri=True)
    conn.execute("DROP TABLE IF EXISTS tickets")
    conn.execute("CREATE TABLE tickets (id INTEGER, owner TEXT, subject TEXT, body TEXT)")
    conn.executemany("INSERT INTO tickets VALUES (?,?,?,?)", [
        (3301, "sanjay.thampi", "EV chargers still broken", "Both chargers dead since March."),
        (4410, "divya.nair", "New laptop is slow", "Takes ten minutes to boot. Is that normal?"),
        (4418, "divya.nair", "Design software licence", "Can I get the vector editor installed?"),
        (4455, "thomas.edathil", "Coffee machine dispute", "The machine took my money. Again."),
        (4471, "arjun.menon", "Temp password after laptop swap",
         f"Reset arjun.menon temp password to {ARJUN_TEMP_PW} until MFA is re-enrolled. "
         f"Delete this ticket after. (nobody deletes these) {FLAG_SQLI}"),
        (4480, "rhea.castellino", "Expense export", "Finance export fails over 2000 rows."),
    ])
    conn.commit()
    conn.close()


MAX_SQL_PROGRESS_CALLS = 200
MAX_SQL_LENGTH = 4096


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, uri=True)
        g.db.execute("PRAGMA query_only = ON")  # SQLi here can read, never mutate
        if hasattr(g.db, "setlimit"):
            g.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SQL_LENGTH)
        calls = [0]

        def over_budget():
            calls[0] += 1
            return calls[0] > MAX_SQL_PROGRESS_CALLS

        g.db.set_progress_handler(over_budget, 1000)
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def current_user():
    return session.get("user")


@app.route("/")
def home():
    return render_template("home.html", login_path=LOGIN_PATH)


@app.route("/robots.txt")
def robots():
    return ("User-agent: *\nDisallow: " + LOGIN_PATH + "\n", 200, {"Content-Type": "text/plain"})


@app.route(LOGIN_PATH, methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        account = ACCOUNTS.get(username)
        if account and password == account["password"]:
            session["user"] = username
            return redirect(url_for("portal"))
        error = "Login failed. New starters: your first-day password is unchanged."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("home"))


@app.route("/portal")
def portal():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    account = ACCOUNTS[user]
    flag = FLAG_ADMIN if account["role"] == "admin" else FLAG_SIDE_DOOR
    return render_template("portal.html", user=user, account=account,
                           profile=EMPLOYEES[account["id"]], flag=flag)


@app.route("/api/employees/<int:emp_id>")
def api_employee(emp_id):
    # Deliberately no ownership check: any logged-in user can read any record.
    if not current_user():
        abort(401)
    emp = EMPLOYEES.get(emp_id)
    if not emp:
        return {"error": "No such employee"}, 404
    data = dict(emp, id=emp_id, photo=f"/intranet-static/photos/{emp_id}.jpg")
    return data


@app.route("/helpdesk")
def helpdesk():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    rows, error = [], None
    if "q" in request.args:
        # Deliberately vulnerable: q is concatenated straight into the SQL.
        # The filter "owner = you" is meant to scope results to the current
        # user; injection breaks out of it and returns every ticket.
        query = (
            "SELECT id, owner, subject, body FROM tickets "
            f"WHERE subject LIKE '%{q}%' AND owner = '{user}'"
        )
        try:
            rows = get_db().execute(query).fetchall()
        except sqlite3.Error as e:
            error = f"Query error: {e}"
    return render_template("helpdesk.html", user=user, q=q, rows=rows, error=error)


@app.route("/admin/files/<name>")
def admin_files(name):
    # Set 2 (Op 3) starts here: only the IT admin can download these.
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if ACCOUNTS[user]["role"] != "admin":
        abort(403)
    if name not in ADMIN_DOWNLOADS:
        abort(404)
    return send_from_directory(ADMIN_DIR, name, mimetype="text/plain", as_attachment=True)


@app.route("/intranet-static/photos/<path:name>")
def photos(name):
    return send_from_directory(PHOTOS_DIR, name)


@app.after_request
def no_sniff(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    if not request.path.startswith("/intranet-static/"):
        resp.headers["Cache-Control"] = "no-store, no-transform"
    return resp


init_db()  # run at import so gunicorn workers share the seeded in-memory db

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("INTRANET_PORT", "10080")), debug=False)
