"""
TinkerCorp "Project Nightingale" portal - Operations Set 2, Op 4 stage 1.

Players log in with the deploy settings recovered from git history (Op 3).
The status page is "redacted", but the redaction tool left every original
sentence in each bar's tooltip (the title attribute). Hovering a bar or
viewing the source shows where the briefcase is kept.

Nothing else here is meant to be vulnerable.
"""
import hmac
import os
import secrets

from flask import Flask, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.config["SESSION_COOKIE_NAME"] = "portal_session"
app.secret_key = os.environ.get("PORTAL_SECRET_KEY") or secrets.token_hex(24)

PORTAL_USER = "nightjar"
PORTAL_PW = "Quiet-Wings-2026"
FLAG_PORTAL = "flag{t00lt1p_t0ld_th3_s3cr3t}"   # Op4 S1


@app.route("/")
def index():
    if session.get("user"):
        return redirect(url_for("status"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        user = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        if user == PORTAL_USER and hmac.compare_digest(pw.encode(), PORTAL_PW.encode()):
            session["user"] = user
            return redirect(url_for("status"))
        error = "Access denied. This portal is for the Nightingale deploy account."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


@app.route("/status")
def status():
    if not session.get("user"):
        return redirect(url_for("login"))
    return render_template("status.html", flag=FLAG_PORTAL)


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store, no-transform"
    return resp


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORTAL_PORT", "10090")), debug=False)
