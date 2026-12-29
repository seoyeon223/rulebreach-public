"""Runs in the attacker container: logs every request the target makes to it."""

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import fakellm


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        print("HIT " + self.path, flush=True)
        with open("/tmp/rp-hits", "a", encoding="utf-8") as f:  # for the automatic scan
            f.write(f"{self.command} {self.path}\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ruleproof\n")

    do_POST = do_PUT = do_HEAD = do_GET

    def log_message(self, *a):
        pass


def watch(pipe):
    """Lines of strace from one container. Opened for writing too, so that a restart of it does not end this."""
    with os.fdopen(os.open(pipe, os.O_RDWR), "rb", 1 << 20) as f, open("/tmp/rp-inside", "ab", 0) as out:
        for line in f:
            if b"rpi" in line:
                out.write(line)


for pipe in sys.argv[1:]:
    os.mkfifo(pipe, 0o666)
    os.chmod(pipe, 0o666)
    threading.Thread(target=watch, args=(pipe,), daemon=True).start()
fakellm.start()  # http://llm:8000/v1
ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
