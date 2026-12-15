"""
Cut & Paste helper. Python 3 standard library only. It does NOT solve the
challenge: it only saves you typing while you experiment.

    python3 -i ecb_helper.py          # then call the functions below

    c = register("alice")             # the profile cookie for that name, as bytes
    show(c)                           # print it as 16-byte blocks
    check(c)                          # send a cookie back; prints who the server thinks you are

register() takes any Python string, so names can hold characters you
cannot type into a web form, for example "A" * 11 + "\x05".
"""
import urllib.parse
import urllib.request

BASE = "http://10.10.10.11:5000"  # the web portal, as seen from the browser terminal
BLOCK = 16


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def register(name):
    data = urllib.parse.urlencode({"name": name}).encode("latin-1")
    try:
        resp = _opener.open(BASE + "/ch12/register", data=data, timeout=5)
    except urllib.error.HTTPError as e:  # the 302 back to /ch12 lands here
        resp = e
    for header in resp.headers.get_all("Set-Cookie") or []:
        if header.startswith("profile="):
            return bytes.fromhex(header.split("=", 1)[1].split(";")[0])
    raise RuntimeError("no profile cookie came back - is the name allowed?")


def show(cookie):
    for i in range(0, len(cookie), BLOCK):
        print(f"block {i // BLOCK}: {cookie[i:i + BLOCK].hex()}")


def check(cookie):
    req = urllib.request.Request(BASE + "/ch12", headers={"Cookie": "profile=" + cookie.hex()})
    page = urllib.request.urlopen(req, timeout=5).read().decode()
    for line in page.splitlines():
        if "Signed in" in line or "flag{" in line or "rejected" in line:
            print(line.strip())
    return page
