"""Stands before the mini app, as a gateway would: gives tokens and passes requests on."""

import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            with urllib.request.urlopen("http://target:8000" + self.path, timeout=5) as r:
                self.answer(200, r.read())
        except urllib.error.HTTPError as exc:
            self.answer(exc.code, exc.read())
        except OSError:
            self.answer(502, b"starting")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/token":
            self.answer(200, b'{"token": "0123456789abcdef-token"}')
        else:
            self.answer(200, (self.headers.get("Authorization") or "nobody").encode())

    def answer(self, status, body):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("0.0.0.0", 8080), H).serve_forever()
