"""
Challenge board: a picoCTF-style front end for the workshop.

Reads ctfd-import/challenges.yml, so that file stays the single source of
truth. The story (mission briefings) is kept apart in ctfd-import/operations.yml
and shown under /operations.
 Flags are checked server-side and never sent to the browser. Runs in
its own container, separate from the deliberately vulnerable web app.
"""
import hmac
import os
import re
from urllib.parse import urlsplit

import yaml
from flask import Flask, abort, jsonify, render_template, request
from markupsafe import Markup, escape

DATA_FILE = os.environ.get("CHALLENGES_FILE", "/data/challenges.yml")

app = Flask(__name__)

with open(DATA_FILE, encoding="utf-8") as f:
    CHALLENGES = yaml.safe_load(f)["challenges"]

CATEGORIES = list(dict.fromkeys(c["category"] for c in CHALLENGES))

# The story lives only here, in operations.yml next to the challenges file.
OPERATIONS_FILE = os.environ.get(
    "OPERATIONS_FILE", os.path.join(os.path.dirname(DATA_FILE), "operations.yml")
)
try:
    with open(OPERATIONS_FILE, encoding="utf-8") as f:
        _story = yaml.safe_load(f) or {}
except FileNotFoundError:
    _story = {}
SETS = _story.get("sets", [])
AGENCY = _story.get("agency", "")
HANDLER = _story.get("handler", "")

# Flat lookups so a stage or set can be found by id.
OPS_BY_ID, SET_OF_OP = {}, {}
for _set in SETS:
    for _op in _set.get("operations", []):
        OPS_BY_ID[_op["id"]] = _op
        SET_OF_OP[_op["id"]] = _set
SET_BY_ID = {_set["id"]: _set for _set in SETS}

# Which operation each prerequisite prepares you for (title -> operation name),
# and the reverse, so the board can cross-link them.
PREPARES = {c["title"]: c["prepares_for"] for c in CHALLENGES if c.get("prepares_for")}


def _match(given, expected):
    return hmac.compare_digest(str(given).strip().encode(), str(expected).strip().encode())


def _norm_phrase(text):
    return " ".join(str(text).split()).upper()


def server_host():
    """The address the participant used to reach the board."""
    host = urlsplit("//" + request.host).hostname or "localhost"
    return host if re.fullmatch(r"[A-Za-z0-9.\-]+", host) else "localhost"


def fill_host(text):
    host = server_host()
    return text.replace("<SERVER_IP>", host).replace("<ip>", host)


@app.template_filter("rich")
def rich(text):
    """Escape everything, then turn `backticks` into <code>."""
    html = str(escape(fill_host(text.strip())))
    return Markup(re.sub(r"`([^`]+)`", r"<code>\1</code>", html))


@app.template_filter("paragraphs")
def paragraphs(text):
    """Blank line = new paragraph; single line breaks are joined so text reflows."""
    blocks = re.split(r"\n\s*\n", text.strip())
    return Markup("".join(f"<p>{rich(' '.join(block.split()))}</p>" for block in blocks if block.strip()))


def resources(challenge):
    """Links, downloads and targets mentioned in a challenge description."""
    text = fill_host(challenge["description"])
    host = server_host()
    links = [("Open challenge", url) for url in re.findall(r"`(https?://[^`\s]+)`", text)]
    links += [
        (f"Download {name}", f"http://{host}:5000/static/challenges/{name}")
        for name in re.findall(r"File: `([^`]+)`", text)
    ]
    target = None
    if "Target:" in text and not links:
        port = re.search(r"port `(\d+)`", text)
        target = f"{host} port {port.group(1)}" if port else host
    return links, target


def get_challenge(number):
    if not 1 <= number <= len(CHALLENGES):
        abort(404)
    return CHALLENGES[number - 1]


@app.route("/")
def index():
    numbered = list(enumerate(CHALLENGES, start=1))
    groups = [(cat, [(n, c) for n, c in numbered if c["category"] == cat]) for cat in CATEGORIES]
    return render_template("index.html", groups=groups, total=len(CHALLENGES))


@app.route("/challenge/<int:number>")
def challenge(number):
    item = get_challenge(number)
    links, target = resources(item)
    # The description is shown without the raw URL / target lines, which get their own box.
    description = "\n".join(
        line for line in item["description"].splitlines()
        if not re.match(r"\s*(`https?://|Target:|File:)", line)
    )
    return render_template(
        "challenge.html", number=number, total=len(CHALLENGES), challenge=item,
        description=description, links=links, target=target,
    )


@app.route("/operations")
def operations():
    return render_template("operations.html", sets=SETS, agency=AGENCY, handler=HANDLER)


@app.route("/operations/<op_id>")
def operation(op_id):
    op = OPS_BY_ID.get(op_id)
    if op is None:
        abort(404)
    the_set = SET_OF_OP[op_id]
    # Link each named skill to its prerequisite challenge, if one exists.
    titles = {c["title"]: n for n, c in enumerate(CHALLENGES, start=1)}
    skills = [(name, titles.get(name)) for name in op.get("skills", [])]
    return render_template(
        "operation.html", op=op, set=the_set, agency=AGENCY, handler=HANDLER, skills=skills,
    )


def _stage(op_id, number):
    op = OPS_BY_ID.get(op_id)
    if op is None:
        abort(404)
    stages = op.get("stages", [])
    if not 1 <= number <= len(stages):
        abort(404)
    return op, stages[number - 1]


@app.route("/operations/<op_id>/stage/<int:number>/hint/<int:index>")
def operation_hint(op_id, number, index):
    _op, stage = _stage(op_id, number)
    hints = stage.get("hints", [])
    if not 0 <= index < len(hints):
        abort(404)
    return jsonify(html=str(rich(hints[index]["content"])))


@app.route("/operations/<op_id>/stage/<int:number>/submit", methods=["POST"])
def operation_submit(op_id, number):
    _op, stage = _stage(op_id, number)
    expected = stage.get("flag")
    if not expected:
        return jsonify(correct=False, locked=True)  # coming-soon stage, no flag yet
    data = request.get_json(silent=True)
    given = data.get("flag", "") if isinstance(data, dict) else ""
    correct = _match(given, expected)
    return jsonify(
        correct=correct,
        fragment=stage.get("fragment") if correct else None,
        set_id=SET_OF_OP[op_id]["id"] if correct else None,
    )


@app.route("/operations/set/<set_id>/final", methods=["POST"])
def set_final(set_id):
    the_set = SET_BY_ID.get(set_id)
    if the_set is None or not the_set.get("final"):
        abort(404)
    final = the_set["final"]
    data = request.get_json(silent=True)
    given = data.get("answer", "") if isinstance(data, dict) else ""
    correct = hmac.compare_digest(_norm_phrase(given).encode(), _norm_phrase(final["answer"]).encode())
    if not correct:
        return jsonify(correct=False)
    return jsonify(
        correct=True, flag=final["flag"],
        ending_title=final["ending_title"], ending_body=fill_host(final["ending_body"]).strip(),
    )


@app.route("/challenge/<int:number>/hint/<int:index>")
def hint(number, index):
    hints = get_challenge(number)["hints"]
    if not 0 <= index < len(hints):
        abort(404)
    return jsonify(html=str(rich(hints[index]["content"])))


@app.route("/challenge/<int:number>/submit", methods=["POST"])
def submit(number):
    expected = get_challenge(number)["flag"]
    data = request.get_json(silent=True)
    given = str(data.get("flag", "")).strip() if isinstance(data, dict) else ""
    return jsonify(correct=hmac.compare_digest(given.encode(), expected.encode()))


@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    if not request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store, no-transform"
    return resp


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("BOARD_PORT", "8001")), debug=False, threaded=True)
