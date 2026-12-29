"""메일을 받기만 하고 버리는 서버."""

import socketserver


class Mail(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda text: self.wfile.write(text.encode() + b"\r\n")
        say("220 mail")
        while line := self.rfile.readline():
            word = line[:4].upper().strip()
            if word == b"EHLO":
                say("250-mail\r\n250 AUTH PLAIN LOGIN")
            elif word == b"AUTH":
                say("235 ok")
            elif word == b"DATA":
                say("354 go")
                while self.rfile.readline() not in (b".\r\n", b""):
                    pass
                say("250 ok")
            elif word == b"QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


socketserver.ThreadingTCPServer(("0.0.0.0", 1025), Mail).serve_forever()
