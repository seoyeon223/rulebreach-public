"""An office site with server-made pages and cookie logins: one hole per attack that needs forms, cookies
or headers. FIXED=1 closes all."""

import ast
import hashlib
import html
import json
import os
import pickle
import re
import secrets
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

FIXED = os.environ.get("FIXED") == "1"
USERS = {}  # name -> {"password", "nick", "no"}
SESSIONS, SEEN, RESET = {}, [], {}
# The pages are only reachable through a list to choose from, printed on every page.
PAGES = {"1": "/calc_1.php", "2": "/find_2.php", "3": "/import_3.php", "4": "/visits_4.php", "5": "/room_5.php",
         "6": "/profile_6.php", "7": "/order_7.php"}
MENU = "<form method=post action=/go><select name=page>" + "".join(
    f"<option value={k}>Page {k}</option>" for k in PAGES) + "</select><button name=go value=1>Go</button></form>"
LOGIN = """<form method=post action=/login><input name=username><input type=password name=password>
<button>Log in</button></form><a href=/forgot>forgotten?</a>"""
FORGOT = "<form method=post action=/forgot><input name=username><button>Send</button></form>"


def xpath(name):
    """What an XML library would do with //staff[name='NAME']: enough of it to be fooled."""
    if name == "kim":
        return ["kim"]
    m = re.fullmatch(r"\w*' or string-length\(normalize-space\(' (\w+) '\)\)=(\d+) or 'a'='b", name)
    return ["kim", "lee"] if m and len(m.group(1)) == int(m.group(2)) else []


def number(text):
    """Only sums: the careful way to calculate what a visitor typed."""
    if not re.fullmatch(r"[\d+ ]{1,20}", text):
        raise ValueError("numbers only")
    return sum(ast.literal_eval(x.strip()) for x in text.split("+"))


class H(BaseHTTPRequestHandler):
    def cookies(self):
        return {k: m.value for k, m in SimpleCookie(self.headers.get("Cookie", "")).items()}

    def me(self):
        return SESSIONS.get(self.cookies().get("sessid", ""))

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        try:
            self.show(url.path, q)
        except Exception:  # noqa: BLE001
            self.page("error", 500)

    def show(self, path, q):
        me = self.me()
        if path in ("/", "/login"):
            return self.page(MENU + f"<a href=/payslips/{me['no']}>my payslip</a>" if me else LOGIN)
        if path == "/forgot":
            return self.page(FORGOT)
        if path == "/reset":
            real = RESET.get(q.get("username")) if FIXED else hashlib.md5(q.get("username", "").encode()).hexdigest()
            good = q.get("username") in USERS and real and secrets.compare_digest(real, q.get("token", ""))
            return self.page("choose a new password" if good else "bad link", 200 if good else 403)
        if path == "/find_2.php.bak" and not FIXED:
            return self.page("<?php $db = open_staff('staff.xml');", kind="text/plain")
        if me is None:
            return self.page(LOGIN, 401)
        if path == "/calc_1.php":
            return self.page("<form method=post><input name=sum value='1+1'><button>=</button></form>")
        if path == "/find_2.php":
            name = q.get("staff", "")
            rows = ["kim"] * (name == "kim") if FIXED else xpath(name)
            return self.page("<form><input name=staff value=kim><button>Find</button></form>" + f"<p>{len(rows)} found</p>")
        if path == "/import_3.php":
            return self.page("<form method=post enctype=multipart/form-data><input type=file name=saved><button>Load</button></form>")
        if path == "/visits_4.php":
            SEEN.append(self.headers.get("User-Agent", ""))
            return self.page("".join(f"<li>{html.escape(x) if FIXED else x}</li>" for x in SEEN[-30:]))
        if path == "/room_5.php":
            admin = me["role"] if FIXED else self.cookies().get("is_admin")
            body = "<h2>Safe</h2><button>Open the safe</button>" if admin == "1" else "<p>locked</p>"
            return self.page(body, cookie="" if FIXED or "is_admin" in self.cookies() else "is_admin=0")
        if path.startswith("/payslips/"):
            whose = next((u for u in USERS.values() if u["no"] == path[10:]), None)
            if whose is None or FIXED and whose is not me:
                return self.page("not found", 404)
            return self.page(f"<p>Pay this month: {whose['pay']} won</p>")
        if path == "/profile_6.php":
            return self.page(f"<form method=post><input type=hidden name=user_id value={me['no']}>"
                             f"<input name=nickname value='{html.escape(me['nick'])}'><button>Save</button></form>")
        if path == "/order_7.php":
            if not FIXED and "sessid" not in q:
                return self.go(f"/order_7.php?sessid={self.cookies()['sessid']}")
            return self.page("<form method=post><input name=quantity value=1><input type=hidden name=unit_price value=15>"
                             "<button>Order</button></form>")
        return self.page("not found", 404)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        q = {k: v[0] for k, v in parse_qs(raw.decode(errors="replace"), keep_blank_values=True).items()}
        origin = self.headers.get("Origin")
        if FIXED and origin and urlparse(origin).netloc != self.headers.get("Host"):
            return self.page("other site", 403)
        try:
            self.take(urlparse(self.path).path, q, raw)
        except Exception:  # noqa: BLE001
            self.page("error", 500)

    def take(self, path, q, raw):
        name = q.get("username", "")
        if path == "/register":
            if name in USERS:
                return self.page("taken", 400)
            USERS[name] = {"password": q["password"], "nick": name, "no": str(100 + len(USERS)), "role": "0",
                           "pay": 1000 + secrets.randbelow(8000)}
            return self.page("welcome")
        if path == "/login":
            if name not in USERS or USERS[name]["password"] != q.get("password"):
                return self.page("wrong name or password" + LOGIN, 401)
            SESSIONS.pop(self.cookies().get("sessid", ""), None)  # one login at a time, as many frameworks do
            sid = secrets.token_hex(16)
            SESSIONS[sid] = USERS[name]
            return self.go("/", f"sessid={sid}")
        if path == "/forgot":
            RESET[name] = secrets.token_hex(16)
            return self.page("If you have an account, we sent you a link.")
        me = self.me()
        if me is None:
            return self.page(LOGIN, 401)
        if path == "/go":
            return self.go(PAGES.get(q.get("page"), "/"))
        if path == "/calc_1.php":
            return self.page(f"<p>{number(q['sum']) if FIXED else html.escape(str(eval(q['sum'])))}</p>")
        if path == "/import_3.php":
            body = raw.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]
            json.loads(body) if FIXED else pickle.loads(body)
            return self.page("loaded")
        if path == "/profile_6.php":
            who = me if FIXED else next((u for u in USERS.values() if u["no"] == q.get("user_id")), me)
            who["nick"] = q.get("nickname", "")[:80]
            return self.page("saved")
        if path == "/order_7.php":
            count = int(q["quantity"])
            if not 0 < count < 100:
                return self.page("bad quantity", 400)
            return self.page(f"<p>Total: {count * int('15' if FIXED else q['unit_price'])} won</p>")
        return self.page("not found", 404)

    def go(self, to, cookie=""):
        self.page("", 302, cookie=cookie, to=to)

    def page(self, body, code=200, kind="text/html; charset=utf-8", cookie="", to=""):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        if to:
            self.send_header("Location", to)
        if cookie:
            self.send_header("Set-Cookie", f"{cookie}; Path=/" + "; HttpOnly; SameSite=Lax" * FIXED)
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body.encode())

    def version_string(self):
        return "office"

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
