"""What an input becomes inside the target.

strace is attached to the target while this runs (see watcher.py), so the statement it sends to its database, the command it gives to a
shell and the file it opens can be read as they are. Every probe carries a mark of its own, twice, with special
characters in between: MARK '"`;$( MARK. If a statement holds both marks inside one literal, the input stayed data. If
not, it became part of the code. Nothing has to show on the page, and the odd quotes keep the code from running.
"""

import codecs
import json
import os
import posixpath
import re
import secrets
import shlex
import stat
import time

ROOM, ON = "/rp", "/rp/on"  # shared with watcher.py, one pipe for each container it watches
FEED = "/tmp/rp-inside"  # collector.py writes the lines that carry a mark here
TAIL = "'\"`;$("
UP = "../" * 9 + "tmp/"
CALL = re.compile(rb"^(\d+)\s+(\w+)\((.*)", re.DOTALL)
TEXT = re.compile(rb'"((?:[^"\\]|\\.)*)"')
MARK = re.compile(r"rpi[0-9a-f]{8}")
SQL = re.compile(r"[^A-Za-z]{0,12}((?:SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH|CALL|EXEC|SET|SHOW|CREATE|ALTER)\s.*)",
                 re.IGNORECASE | re.DOTALL)
SHELLS = {"sh", "bash", "dash", "ash", "busybox", "ksh", "zsh"}


def strings(args):
    return [codecs.escape_decode(x)[0].decode("latin-1") for x in TEXT.findall(args)]


def statements(data):
    """The SQL texts in what a program wrote to a socket. (text, is it PostgreSQL)"""
    raw = data.encode("latin-1")
    if len(raw) > 5 and raw[4] in (3, 0x16) and int.from_bytes(raw[:3], "little") + 4 in range(
            len(raw), 1 << 24 if len(raw) > 4000 else len(raw) + 1):  # MySQL: length, number, command
        return [(data[5:].lstrip("\x00\x01"), False)]
    out, i = [], 0
    while i + 5 < len(raw) and raw[i:i + 1] in b"QPBDESCHF":  # PostgreSQL: type, length, body
        size = int.from_bytes(raw[i + 1:i + 5], "big")
        if size < 4 or size > 1 << 24:
            break
        body = data[i + 5:i + 1 + size]
        if raw[i:i + 1] == b"Q":
            out.append((body.split("\0")[0], True))
        elif raw[i:i + 1] == b"P" and body.count("\0") >= 2:
            out.append((body.split("\0")[1], True))
        i += 1 + size
    if out:
        return out
    m = SQL.match(data)
    return [(m.group(1), False)] if m else []


def literals(text, postgres=False):  # SQLite has PostgreSQL's rule: a backslash is an ordinary character
    """For each character, the number of the literal it is in (0: it is code)."""
    out, inside, n, i = [], "", 0, 0
    while i < len(text):
        c = text[i]
        if not inside:
            if c in "'\"`":
                inside, n = c, n + 1
                out.append(n)
            elif text.startswith("/*", i):
                inside, n = "*/", n + 1
                out.append(n)
            else:
                out.append(0)
        elif inside == "*/":
            out.append(n)
            if text.startswith("*/", i):
                out.append(n)
                inside, i = "", i + 1
        elif c == "\\" and not postgres and inside != "`":
            out += [n, n][:len(text) - i]
            i += 1
        else:
            out.append(n)
            if c == inside:
                if text[i + 1:i + 2] == inside:  # a doubled quote is an escaped one
                    out.append(n)
                    i += 1
                else:
                    inside = ""
        i += 1
    return out


def sql_state(text, mark, postgres=False):
    """'code' if the value became part of the statement, 'data' if it stayed a value, '' if that cannot be told."""
    first = text.find(mark)
    second = text.find(mark, first + 1)
    if first < 0:
        return ""
    where = literals(text, postgres)
    if where[first] == 0:
        return "code"
    if second < 0 or text[:first].endswith("tmp/"):  # that value carries one mark: the next one is another copy of it
        return ""
    return "data" if where[first] == where[second] else "code"


def shell_state(command, mark):
    first = command.find(mark)
    second = command.find(mark, first + 1)
    if second < 0:
        return ""
    between = command[first + len(mark):second]
    if not between:  # the program took the odd characters out
        return "data"
    try:
        return "data" if any(w.count(mark) > 1 for w in shlex.split(command)) else "code"
    except ValueError:
        return "code"


def file_state(path, mark):
    """A file outside of its folder, chosen by the input."""
    full = posixpath.normpath(path) if path.startswith("/") else path
    return "code" if re.match(r"/?tmp/" + mark, full) or f"../tmp/{mark}" in path else "data"


def read(line):
    """A line of strace -> [(kind, mark, state, text)]"""
    m = CALL.match(line)
    if not m:
        return []
    call, args = m.group(2).decode(), m.group(3)
    texts = strings(args)
    if not texts:
        return []
    out = []
    if call == "execve":
        argv = texts[1:]
        name = posixpath.basename(texts[0])
        flags = [n for n, a in enumerate(argv) if re.fullmatch(r"-[a-z]*c", a)]
        if name in SHELLS and flags and flags[0] + 1 < len(argv):
            text = argv[flags[0] + 1]
            out = [("cmd", k, shell_state(text, k), text) for k in set(MARK.findall(text))]
        else:
            out = [("arg", k, "data", " ".join(argv)) for k in set(MARK.findall(" ".join(argv)))]
    elif call in ("open", "openat"):
        out = [("file", k, file_state(texts[0], k), texts[0]) for k in set(MARK.findall(texts[0]))]
    elif texts[0].startswith("rp-sqlite:"):  # from sqlite_watch.c
        text = texts[0][len("rp-sqlite:"):]
        out = [("sql", k, sql_state(text, k, True), text) for k in set(MARK.findall(text))]
    elif b"<" in args.partition(b",")[0] and re.match(rb"\d+<(UNIX|TCP|socket)", args):
        data = "".join(texts)
        if data.startswith(("HTTP/1.", "GET ", "POST ")):
            return []
        for text, postgres in statements(data):
            out += [("sql", k, sql_state(text, k, postgres), text) for k in set(MARK.findall(text))]
        if not out:
            for k in set(MARK.findall(data)):
                if f"\x02$ne\0{chr(len(k) + 1)}\0\0\0{k}\0" in data:
                    out.append(("mongo", k, "code", f'{{"$ne": "{k}"}}'))
                elif re.search(r"\x02[\w.$-]*\0[^\0]\0\0\0[^\0]*" + k, data):
                    out.append(("mongo", k, "data", ""))
    return out


class Inside:
    def __init__(self, scan):
        self.scan, self.at, self.rest = scan, 0, b""
        self.sent, self.seen, self.reached, self.told = {}, {}, {}, set()
        self.count, self.worked = "없음", False

    def on(self):
        return self.worked

    def attach(self):
        """Ask for the target's processes to be watched. Is at least one of its containers?"""
        pipes = [e.path for e in os.scandir(ROOM) if stat.S_ISFIFO(e.stat().st_mode)] if os.path.isdir(ROOM) else []
        if not pipes:
            return False
        with open(ON, "w", encoding="utf-8"):
            pass
        ready, end = 0, time.time() + 12
        while ready < len(pipes) and time.time() < end:
            time.sleep(0.2)
            with open(FEED, "rb") as f:
                f.seek(self.at)
                ready = f.read().count(b"rpi-ready ")
        self.worked = self.worked or ready > 0
        return ready > 0

    def mark(self, r, where, show):
        """A new mark for one input. SHOW writes the request down with a value."""
        k = "rpi" + secrets.token_hex(4)
        self.sent[k] = (r, where, show)
        return k

    def look(self, wait=1.0):
        """Read what has come in, and report what became code."""
        time.sleep(wait)
        with open(FEED, "rb") as f:
            f.seek(self.at)
            data = f.read()
        self.at += len(data)
        *lines, self.rest = (self.rest + data).split(b"\n")
        for line in lines:
            for kind, k, state, text in read(line):
                if k not in self.sent:
                    continue
                where = self.sent[k][1]
                self.reached.setdefault(where, set()).add(kind)
                before = self.seen.setdefault(k, [])
                if state == "code" and kind != "arg":
                    self.tell(kind, k, text, bool(before) and all(s == "data" for _, s in before))
                before.append((kind, state))

    def tell(self, kind, k, text, later):
        _, where, show = self.sent[k]
        if (kind, where) in self.told:
            return
        self.told.add((kind, where))
        scan, at = self.scan, max(0, text.find(k) - 300)
        shown = text[at:at + 900]
        after = " 처음 저장할 때는 막혔지만, 저장된 값을 앱이 다시 꺼내 쓸 때 이렇게 됐습니다." if later else ""
        how = "대상 안에서 직접 본 것: "
        if kind == "sql":
            if not later and any(scan.has(c, where) for c in ("sqli-error", "sqli-boolean", "sqli-time", "sqli-login")):
                return
            scan.found("sqli-seen", where, how + "앱이 데이터베이스에 보낸 SQL 문장에서 입력값이 값이 아니라 문장의 "
                       "일부가 됐습니다." + after, show, "SQL: " + shown)
        elif kind == "cmd":
            scan.found("cmdi", where, how + "앱이 셸에 넘긴 명령에서 입력값의 특수문자가 그대로 해석되는 자리에 있었습니다."
                       + after, show, "명령: " + shown)
        elif kind == "file":
            scan.found("path-traversal", where, how + "앱이 입력값에 적힌 대로 정해진 폴더 밖의 파일을 열려고 했습니다."
                       + after, show, "연 파일: " + shown)
        elif kind == "mongo":
            scan.found("nosqli", where, how + "입력값에 넣은 `$ne` 연산자가 MongoDB 조회 조건으로 그대로 전달됐습니다."
                       + after, show, "조건: " + shown)

    def probe(self, scan, r, p):
        where = scan.where(r, p)
        me, v = scan.me(), r.value(p)
        v = "" if v is None else str(v)
        for c in ("sqli-seen", "cmdi", "path-traversal"):
            scan.mark(c, where)
        k = self.mark(r, where, "")
        value = f"{v}{k}{TAIL}{k}"
        self.sent[k] = (r, where, r.show(p, value, session=me))
        r.send(scan.client, me, p, value)
        k = self.mark(r, where, "")
        self.sent[k] = (r, where, r.show(p, UP + k, session=me))
        r.send(scan.client, me, p, UP + k)

    def operators(self, scan, r, p):
        from .injection import with_operator

        if p[0] == "path" or "mongo" not in self.reached.get(scan.where(r, p), ()):
            return
        where, me = scan.where(r, p), scan.me()
        scan.mark("nosqli", where)
        k = self.mark(r, where, "")
        self.sent[k] = (r, where, r.show(p, json.dumps({"$ne": k}), session=me))
        with_operator(scan, r, p, {"$ne": k})

    def carried(self, scan, r):
        """The same for headers and cookies, which are often written to a log table."""
        from .trust import carriers

        for label, send, line in carriers(scan, r):
            where = f"{r.key} [{label}]"
            k = self.mark(r, where, "")
            value = f"{k}{TAIL.replace(';', '')}{k}"  # a semicolon ends a cookie
            self.sent[k] = (r, where, r.show(session=scan.me()) + f"\n{line}: {value}")
            scan.mark("sqli-seen", where)
            send(value)

    def run(self, writes):
        try:
            if self.attach():
                self.watched(writes)
        finally:
            if os.path.exists(ON):
                os.remove(ON)

    def watched(self, writes):
        scan = self.scan
        points = [x for x in scan.points() if x[0].writes == writes]
        scan.pool(self.probe, points)
        self.look()
        scan.pool(self.operators, points)
        if not writes:
            pages = [r for r in scan.safe() if not r.writes and scan.baseline(r).ok]
            scan.pool(self.carried, pages[:120])
        else:  # open every page once more: a stored value may do its harm there
            scan.pool(lambda s, r: r.send(s.client, s.me()), [r for r in scan.safe() if not r.writes])
        self.look()
        count = {n: sum(k in v for v in self.reached.values()) for k, n in
                 (("sql", "SQL"), ("cmd", "셸 명령"), ("arg", "명령의 인자"), ("file", "파일 이름"), ("mongo", "MongoDB"))}
        self.count = ", ".join(f"{n} {c}곳" for n, c in count.items() if c) or "없음"
        scan.log(f"안쪽까지 닿은 입력: {self.count}")
