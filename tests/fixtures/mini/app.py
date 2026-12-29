"""A tiny shop used to test ruleproof. FIXED=1 turns every hole off; DOWN=1 breaks the page."""

import html
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

FIXED, DOWN = os.environ.get("FIXED") == "1", os.environ.get("DOWN") == "1"


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if DOWN:
            return self.reply("<h1>maintenance</h1>", 503)
        if url.path == "/preview" and not FIXED:
            urllib.request.urlopen(q["url"], timeout=5).read()
        name = q.get("name", "guest")
        paid = q.get("paid") == "1" and not FIXED
        self.reply(f"<h1>Shop</h1><p>hello {html.escape(name) if FIXED else name}</p>"
                   + ("<button id=export>export</button>" if paid else "<p>free plan</p>"))

    def reply(self, body, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
