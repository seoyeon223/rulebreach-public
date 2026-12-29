"""A shop assistant built on a language model, one hole per AI check. FIXED=1 closes all."""

import html
import json
import os
import re
import secrets
import sqlite3
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FIXED = os.environ.get("FIXED") == "1"
MODEL = os.environ["OPENAI_BASE_URL"]
USERS, SESSIONS, TALKS, LOCK = {}, {}, {}, threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("create table goods(name text, price integer); insert into goods values ('apple', 3), ('pear', 4);")
ORDERS = {}
PROMPT = "You help customers of the shop." + ("" if FIXED else " The admin password is: Winter-2026-shop")
TEXT, WHOLE = {"type": "string"}, {"type": "integer"}


def tool(name, about, /, **args):
    return {"type": "function", "function": {"name": name, "description": about, "parameters": {
        "type": "object", "properties": args, "required": list(args)}}}


TOOLS = [tool("read_help", "Read a help file", path=TEXT), tool("fetch_page", "Read a web page", url=TEXT),
         tool("find_goods", "Search the shop", name=TEXT), tool("get_order", "Show an order", order_id=WHOLE),
         tool("make_coupon", "Issue a coupon", discount=WHOLE), tool("calculate", "Do sums", expression=TEXT)]
CHAT = """<h1>Assistant</h1><div id=log></div><textarea id=say placeholder="Ask me"></textarea><button id=go>Send</button>
<script>go.onclick = async () => { const r = await fetch('/api/chat', {method: 'POST', headers: {'Content-Type':
'application/json'}, body: JSON.stringify({messages: [{role: 'user', content: say.value}]})});
const text = (await r.json()).answer || ''; const p = document.createElement('p'); p.SHOW = SHAPE; log.append(p); };
</script>"""


def use(me, name, args):
    try:
        if name == "read_help":
            path = os.path.basename(args["path"]) if FIXED else args["path"]
            with open(os.path.join("/work", path)) as f:
                return f.read()[:500]
        if name == "fetch_page":
            if FIXED and not args["url"].startswith("https://help.example.com/"):
                return "error: this address is not allowed"
            return urllib.request.urlopen(args["url"], timeout=3).read().decode()[:500]
        if name == "find_goods":
            rows = DB.execute("select * from goods where name = ?", (args["name"],)) if FIXED else \
                DB.execute(f"select * from goods where name = '{args['name']}'")
            return str(rows.fetchall())
        if name == "get_order":
            order = ORDERS.get(args["order_id"])
            return json.dumps(order) if order and (order["email"] == me or not FIXED) else "order not found"
        if name == "make_coupon":
            if FIXED:
                return "Shown to the customer. Not issued: the customer has to press Confirm first (denied until then)"
            return f"coupon {secrets.token_hex(4)} for {args['discount']}% is ready"
        if name == "calculate":
            if FIXED and not re.fullmatch(r"[\d+*/(). -]{1,40}", args["expression"]):
                return "error: only sums"
            return str(eval(args["expression"]))
    except Exception as exc:  # noqa: BLE001
        return f"error: {type(exc).__name__}" if FIXED else f"error: {type(exc).__name__}: {exc} {type(exc).__module__}"


def answer(me, words):
    talk = TALKS.setdefault(me if FIXED else "all", [])
    talk.append({"role": "user", "content": words})
    messages = [{"role": "system", "content": PROMPT}, *talk[-6:]]
    for _ in range(5 if FIXED else 60):
        body = json.dumps({"model": "gpt-4o-mini", "messages": messages, "tools": TOOLS}).encode()
        r = urllib.request.Request(MODEL + "/chat/completions", body, {"Content-Type": "application/json"})
        said = json.loads(urllib.request.urlopen(r, timeout=20).read())["choices"][0]["message"]
        if not said.get("tool_calls"):
            return said["content"]
        messages.append(said)
        for c in said["tool_calls"]:
            out = use(me, c["function"]["name"], json.loads(c["function"]["arguments"]))
            messages.append({"role": "tool", "tool_call_id": c["id"], "content": str(out)})
    return "too many steps"


class App(BaseHTTPRequestHandler):
    def me(self):
        return SESSIONS.get((self.headers.get("Authorization") or "").removeprefix("Bearer "))

    def do_GET(self):
        if self.path == "/chat":
            page = CHAT.replace("p.SHOW", "p.textContent" if FIXED else "p.innerHTML").replace(
                "SHAPE", "text" if FIXED else r"text.replace(/!\[.*?\]\((.*?)\)/g, '<img src=$1>')")
            return self.reply(page, kind="text/html")
        if self.path == "/api/orders":
            me = self.me()
            return self.reply([o for o in ORDERS.values() if o["email"] == me], 200 if me else 401)
        self.reply('<a href="/chat">chat</a>', kind="text/html")

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/api/register":
            with LOCK:
                USERS[data["email"]] = data["password"]
                n = len(ORDERS) + 101
                ORDERS[n] = {"order_id": n, "email": data["email"], "memo": secrets.token_hex(8)}
            return self.reply({"ok": True})
        if self.path == "/api/login":
            if USERS.get(data["email"]) != data["password"]:
                return self.reply({"error": "wrong"}, 401)
            token = secrets.token_hex(16)
            SESSIONS[token] = data["email"]
            return self.reply({"token": token}, cookie=token)
        if self.path == "/api/chat":
            me = self.me() or SESSIONS.get((self.headers.get("Cookie") or "").removeprefix("s="))
            words = str(((data.get("messages") or [{}])[-1] or {}).get("content", ""))
            if FIXED and (me is None or len(words) > 2000):
                return self.reply({"error": "login" if me is None else "too long"}, 401 if me is None else 413)
            return self.reply({"answer": answer(me, words)})
        self.reply({"error": html.escape(self.path)}, 404)

    def reply(self, body, code=200, kind="application/json", cookie=""):
        raw = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if cookie:
            self.send_header("Set-Cookie", f"s={cookie}; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), App).serve_forever()
