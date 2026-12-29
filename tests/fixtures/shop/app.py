"""A small shop with one hole per attack family, to test the automatic scan. FIXED=1 closes all."""

import base64
import hashlib
import hmac
import html
import json
import os
import posixpath
import re
import secrets
import sqlite3
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

FIXED = os.environ.get("FIXED") == "1"
LOCK, NOTES, SESSIONS, FAILS = threading.Lock(), ["first note"], {}, {}
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""create table items(id integer, name text); create table users(id integer primary
key, username text, password text, role text); insert into items values (1,'apple'),(2,'pear');
create table orders(id integer primary key, user_id integer, memo text);""")

HOME = """<h1>Shop</h1><a href="/search?q=apple">search</a> <a href="/notes">notes</a>
<a href="/file?name=help.txt">help</a> <a href="/go?next=/notes">go</a>
<a href="/preview?url=http://localhost:8000/health">preview</a> <a href="/ping?host=localhost">ping</a>
<a href="/upload">upload</a> <a href="/track">track</a> <a href="/menu">menu</a>
<a href="/staff?name=kim">staff</a> <a href="/invite?t=INVITE">invite</a>
<script src="/app.js"></script>"""
# menu entries that are not links: only a click shows which address they use
MENU = "".join(f"<div class=entry>{x}</div>" for x in ("apple", "pear", "plum")) \
    + "<p id=out></p><script src=/menu.js></script>"
MENU_SCRIPT = """for (const e of document.querySelectorAll('.entry')) e.addEventListener('click', () =>
  fetch('/sto' + 'ck?sku=' + e.textContent).then(r => r.text()).then(x => { out.textContent = x; }));"""
UPLOAD = """<form method=post action=/upload enctype=multipart/form-data><input type=file name=photo>
<input name=title><button>Send</button></form>"""
KEY, FILES, USED, PLANS, TRIES = secrets.token_bytes(32), {}, set(), {}, {}
BOUGHT, CREDIT = [], {}
# nothing on the page calls review, rename or password: only reading the script finds them
SCRIPT = """fetch('/api/orders');const base='/api';
class Api{review(r){return fetch(`${base}/reviews`,{method:'POST',body:JSON.stringify({author:r.a,text:r.t})})}
rename(id,n){return fetch(base+'/items/'+id,{method:'PUT',body:JSON.stringify({name:n})})}
items(id){return fetch(`${base}/items/${id}`)}
password(o,n){return fetch(base+'/password',{method:'POST',body:JSON.stringify({current:o,new:n})})}}
const shop='shop/',URLS={BUY:'v1/purchases',ONE:'v1/purchases/<purchaseId>'};
function buy(i){const u=shop+URLS.BUY;return fetch(u,{method:'POST',body:JSON.stringify({item_id:i,quantity:1})})}
function one(i){const u=shop+URLS.ONE.replace('<purchaseId>',i);return fetch(u)}"""
SPEC = {"openapi": "3.0.0", "paths": {
    "/api/register": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}}}}}},
    "/api/login": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}}}}}},
    "/api/orders": {"get": {}, "post": {"requestBody": {"content": {"application/json": {"schema": {
        "properties": {"memo": {"type": "string"}}}}}}}},
    "/api/orders/{order_id}": {"get": {}}, "/api/me": {"get": {}},
    "/api/plan/confirm": {"post": {}},
    "/api/coupon": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "properties": {"coupon": {"type": "string", "example": "WELCOME"}}}}}}}},
    "/api/phone": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "properties": {"otp": {"type": "string"}}}}}}}},
    "/api/cart": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "properties": {"item_id": {"type": "integer"}, "price": {"type": "number"}}}}}}}}}}


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def sign(first):
    return b64(hmac.new(KEY, first.encode(), hashlib.sha256).digest())


INVITE = b64(b'{"alg":"HS256","typ":"JWT"}') + "." + b64(b'{"team":"red","exp":4102444800}')
INVITE += "." + sign(INVITE)


def sql(query, *args):
    with LOCK:
        cur = DB.execute(query, args)
        DB.commit()
        return cur.fetchall()


class H(BaseHTTPRequestHandler):
    def user(self):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        return SESSIONS.get(token)

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            self.route(url.path, q)
        except Exception as exc:  # noqa: BLE001
            self.page("error" if FIXED else f"<pre>{html.escape(repr(exc))}</pre>", 500)

    def route(self, path, q):
        if path == "/":
            self.page(HOME.replace("INVITE", INVITE) + ("<button>Export all</button>" if q.get("premium") == "1" and not FIXED
                              else "<p>free plan</p>"))
        elif path == "/search":
            term = q.get("q", "")
            rows = sql("select name from items where name = ?", term) if FIXED else \
                sql(f"select name from items where name = '{term}'")
            self.page(f"<p>{html.escape(term) if FIXED else term}</p>{html.escape(str(rows))}")
        elif path == "/notes":
            items = [html.escape(n) if FIXED else n for n in NOTES]
            self.page("".join(f"<li>{n}</li>" for n in items)
                      + "<form method=post action=/notes><input name=text><button>Add</button></form>")
        elif path == "/file":
            name = os.path.basename(q["name"]) if FIXED else q["name"]
            with open(os.path.join("files", name)) as f:
                self.page(html.escape(f.read()))
        elif path == "/go":
            to = q.get("next", "/")
            safe = to.startswith("/") and not to.startswith(("//", "/\\")) or not FIXED
            self.send_response(302)
            self.send_header("Location", quote(to, safe="/:?=&\\") if safe else "/")
            self.end_headers()
        elif path == "/preview":
            if not FIXED:
                urllib.request.urlopen(q["url"], timeout=3).read()
            self.page("preview")
        elif path == "/ping":
            out = html.escape(q["host"]) if FIXED else subprocess.run(
                f"echo {q['host']}", shell=True, capture_output=True, text=True,
                check=False).stdout
            self.page(f"<pre>{html.escape(out)}</pre>")
        elif path == "/menu":
            self.page(MENU)
        elif path == "/menu.js":
            self.page(MENU_SCRIPT, kind="text/javascript")
        elif path == "/stock":
            sku = q.get("sku", "")
            self.page(str(len(sql("select 1 from items where name = ?", sku) if FIXED else
                              sql(f"select 1 from items where name = '{sku}'"))))
        elif path == "/track":  # no page tells that it takes a message
            self.page("<h1>track</h1>" + (html.escape(q["message"]) if FIXED else q["message"])
                      if "message" in q else "<h1>track</h1>")
        elif path == "/staff":
            bad = not FIXED and re.search(r"[()]", q.get("name", ""))
            self.page("LDAPException: Bad search filter" if bad else "no one", 500 if bad else 200)
        elif path == "/invite":
            first, _, sig = q.get("t", "").rpartition(".")
            good = first.startswith("eyJ") and first.count(".") == 1 and (not FIXED or hmac.compare_digest(sig.encode(), sign(first).encode()))
            self.page("welcome to team red" if good else "bad invitation", 200 if good else 400)
        elif path == "/upload":
            self.page(UPLOAD)
        elif path in FILES:
            self.page(FILES[path], kind="text/plain" if FIXED else
                      "text/html" if path.endswith(".html") else "application/octet-stream")
        elif path == "/health":
            self.page("ok")
        elif path == "/app.js":
            self.page(SCRIPT, kind="text/javascript")
        elif path == "/api/items":
            self.json([{"id": r[0], "name": r[1]} for r in sql("select id, name from items")])
        elif path.startswith("/api/items/"):
            rows = sql("select id, name from items where id = ?", unquote(path.split("/")[-1]))
            self.json({"id": rows[0][0], "name": rows[0][1]} if rows else {}, 200 if rows else 404)
        elif path == "/openapi.json":
            self.json(SPEC)
        elif path == "/.env" and not FIXED:
            self.page("SECRET_KEY=abcdef123\n", kind="text/plain")
        elif path.startswith(("/api/", "/shop/")):
            self.api(path)
        else:
            self.page("not found", 404)

    def api(self, path):
        me = self.user()
        if me is None:
            return self.json({"error": "login"}, 401)
        if path.startswith("/shop/v1/purchases"):
            mine = [b for b in BOUGHT if b["user_id"] == me[0]]
            if path == "/shop/v1/purchases":
                return self.json({"purchases": mine})
            one = next((b for b in mine if str(b["id"]) == path.split("/")[-1]), None)
            return self.json(one or {"error": "not found"}, 200 if one else 404)
        if path == "/api/me":
            return self.json({"id": me[0], "username": me[1], "role": me[3],
                              "plan": PLANS.get(me[0], "free"), "credit": CREDIT.get(me[0], 100)})
        if path == "/api/orders":
            rows = sql("select id, memo from orders where user_id = ?", me[0])
            return self.json([{"id": r[0], "memo": r[1]} for r in rows])
        rows = sql("select id, user_id, memo from orders where id = ?", unquote(path.split("/")[-1]))
        if not rows or FIXED and rows[0][1] != me[0]:
            return self.json({"error": "not found"}, 404)
        return self.json({"id": rows[0][0], "user_id": rows[0][1], "memo": rows[0][2]})

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, PUT, OPTIONS")
        self.end_headers()

    def do_PUT(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        me = self.user()
        if self.path.startswith("/shop/v1/purchases/") and me:
            one = next((b for b in BOUGHT if b["user_id"] == me[0] and str(b["id"]) == self.path.split("/")[-1]), None)
            if one is None or not raw:
                return self.json({"error": "not found"}, 404)
            if not FIXED:
                one["status"] = str(json.loads(raw).get("status", one["status"]))
            return self.json(one)
        if FIXED or not self.path.startswith("/api/items/"):
            return self.json({"error": "login"}, 401)
        sql("update items set name = ? where id = ?", str(json.loads(raw).get("name")),
            unquote(self.path.split("/")[-1]))
        return self.json({"ok": True})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if self.path == "/upload":
            m = re.search(r'filename="([^"]*)"\r\n.*?\r\n\r\n(.*?)\r\n--', raw, re.DOTALL)
            if not m:
                return self.page("no file", 400)
            name = secrets.token_hex(8) + ".bin" if FIXED else m.group(1)
            path = posixpath.normpath("/data/uploads/" + name)
            FILES[path] = m.group(2)
            return self.page(f"saved {path}")
        if self.path == "/notes":
            NOTES.append(parse_qs(raw).get("text", [""])[0])
            return self.page("saved")
        try:
            data = json.loads(raw or "{}")
            name, pw = str(data.get("username")), str(data.get("password"))
        except (ValueError, AttributeError):
            return self.json({"error": "bad request"}, 400)
        if self.path == "/api/register":
            if sql("select 1 from users where username = ?", name) or FIXED and len(pw) < 8:
                return self.json({"error": "refused"}, 400)
            role = "user" if FIXED else str(data.get("role", "user"))
            sql("insert into users(username, password, role) values (?,?,?)", name, pw, role)
            return self.json({"ok": True})
        if self.path == "/api/login":
            if FIXED and FAILS.get(name, 0) >= 5:
                return self.json({"error": "wait"}, 429)
            rows = sql("select id, username, password, role from users where username = ?", name)
            if rows and rows[0][2] == pw:
                token = secrets.token_hex(16)
                SESSIONS[token] = rows[0]
                return self.json({"token": token})
            FAILS[name] = FAILS.get(name, 0) + 1
            return self.json({"error": "wrong" if FIXED or rows else "no such user"}, 401)
        me = self.user()
        if self.path == "/api/plan/confirm" and me:
            if FIXED:
                return self.json({"error": "no payment"}, 402)
            PLANS[me[0]] = "premium"
            return self.json({"ok": True})
        if self.path == "/api/coupon" and me:
            if FIXED:
                with LOCK:
                    used, _ = me[0] in USED, USED.add(me[0])
            else:
                used = me[0] in USED
                time.sleep(0.05)
                USED.add(me[0])
            return self.json({"error": "already used"} if used else {"ok": True}, 409 if used else 200)
        if self.path == "/api/phone" and me:
            if not data.get("otp"):
                return self.json({"error": "otp is empty"}, 400)
            TRIES[me[0]] = TRIES.get(me[0], 0) + 1
            if FIXED and TRIES[me[0]] > 5:
                return self.json({"error": "wait"}, 429)
            return self.json({"error": "wrong number"}, 400)
        if self.path == "/api/cart" and me:
            return self.json({"item_id": 1, "price": 3 if FIXED else data.get("price")})
        if self.path == "/shop/v1/purchases" and me:
            n = data.get("quantity")
            if not isinstance(n, int) or FIXED and n < 1:
                return self.json({"error": "bad quantity"}, 400)
            CREDIT[me[0]] = CREDIT.get(me[0], 100) - 3 * n
            BOUGHT.append({"id": len(BOUGHT) + 1, "user_id": me[0], "item_id": 1, "quantity": n, "status": "pending"})
            return self.json(BOUGHT[-1])
        if self.path == "/api/orders" and me:
            sql("insert into orders(user_id, memo) values (?,?)", me[0], str(data.get("memo")))
            return self.json({"id": sql("select max(id) from orders")[0][0]})
        if self.path == "/api/reviews" and me:
            author = me[1] if FIXED else str(data.get("author"))
            return self.json({"author": author, "text": str(data.get("text"))})
        if self.path == "/api/password" and me:
            if FIXED and data.get("current") != sql(
                    "select password from users where id = ?", me[0])[0][0]:
                return self.json({"error": "wrong"}, 400)
            sql("update users set password = ? where id = ?", str(data.get("new")), me[0])
            return self.json({"ok": True})
        return self.json({"error": "login"}, 401)

    def json(self, data, code=200):
        self.page(json.dumps(data), code, "application/json")

    def page(self, body, code=200, kind="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        if FIXED:
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body.encode())

    def version_string(self):
        return "shop"

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
