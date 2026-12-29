"""HTTP for attacks: exact requests, no redirects followed, every exchange can be replayed."""

import collections
import http.client
import json
import random
import re
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from html import escape
from urllib.parse import quote, urlencode, urlsplit

MAX_BODY = 3_000_000
# many sites refuse clients that look like a bot
AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
         "Chrome/141.0.0.0 Safari/537.36")


class Budget(Exception):
    """The request or time limit from the scope file is used up."""


LOGIN_PAGE = re.compile(r"^[^?#]*(?<![^/])(user_?)?(log|sign)[-_]?(in|on)[^/?#]*/?([?#]|$)|"
                        r"[?&](page|p|act(ion)?|do|view|module|route|r)=/?(user_?)?(log|sign)[-_]?(in|on)[\w.-]*(&|$)",
                        re.IGNORECASE)


@dataclass
class Session:
    """One account's credentials."""

    name: str = "anonymous"
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    ids: dict = field(default_factory=dict)  # field name -> value of this account
    storage: dict = field(default_factory=dict)  # localStorage, for the browser
    tab: dict = field(default_factory=dict)  # sessionStorage
    password: str = ""  # typed into password boxes, so that using a "change password" page changes nothing
    in_pages: bool = False  # the browser sends the headers with every request
    again: object = None  # logs in once more and puts the new credentials in here
    turn: int = 0  # how often that happened

    @property
    def anonymous(self):
        return not self.headers and not self.cookies

    def but(self, cookies, usual=None):
        """This login with COOKIES set to our own values. USUAL are cookies a page sets, if the login has none
        by that name after it was repeated. When the login ends, the copy gets the new one too: without that,
        everything sent with the copy would only reach the login page."""
        turn = self.turn  # read first: an older number only means that the copy looks once more
        s = replace(self, headers=dict(self.headers), cookies={**self.cookies, **(usual or {}), **cookies},
                    again=None, turn=0)

        def again(_):
            nonlocal turn
            if not self.again(turn):
                return False
            turn = self.turn
            s.headers, s.cookies = dict(self.headers), {**(usual or {}), **self.cookies, **cookies}
            s.turn += 1
            return True

        s.again = again if self.again else None
        return s


@dataclass
class Response:
    status: int
    headers: list
    body: bytes
    seconds: float

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    @property
    def ok(self):
        return 200 <= self.status < 300

    def header(self, name):
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")

    def all(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def kind(self):
        return self.header("content-type").split(";")[0].strip().lower()

    def json(self):
        try:
            return json.loads(self.body)
        except (ValueError, UnicodeDecodeError):
            return None


def cookies(response):
    """name -> value of the cookies RESPONSE sets."""
    out = {}
    for raw in response.all("set-cookie"):
        name, _, value = raw.split(";")[0].partition("=")
        out[name.strip()] = value.strip().strip('"')
    return out


class Client:
    """Sends requests and notices when one of them takes the whole target down."""

    def __init__(self, base, max_requests, seconds, exclude=(), replay=True):
        u = urlsplit(base)
        self.base, self.host, self.port = base, u.hostname, u.port or 80
        self.max_requests, self.deadline = max_requests, time.time() + seconds
        self.exclude, self.replay = tuple(exclude), replay
        self.step = threading.local()  # is this thread sending a step the scope file itself lists?
        self.hangup = False  # leave as soon as the first bytes of an answer arrive
        self.count, self.restarts = 0, 0
        self.lock, self.fixing = threading.Lock(), threading.Lock()
        self.open = threading.Event()
        self.open.set()
        self.flying = {}  # id -> request being sent
        self.fragile = set()  # requests that took the target down: not attacked any more
        self.culprits = []
        self.sent, self.recent, self.blame = {}, collections.deque(maxlen=60), {}  # to find what takes it down a moment later
        self.token_pages = {}  # name of a one-time field, or a request -> a page that shows the value
        self.refused = {}  # request -> how often it sent a freshly logged in user to the login page
        self.renewed_times = 0
        self.slowest = {}  # request -> the longest it took to answer
        self.silent = {}  # request -> how often no answer came, although the target was alive
        self.busy, self.forged, self.paused = set(), None, 0  # requests refused with 429; can a header reset the limit?
        self.ask_restart = lambda: None
        self.tell = lambda text: None
        self.after_restart = lambda: None

    @contextmanager
    def written(self):
        """Steps the scope file lists, such as a login, may use an address it excludes from the attacks."""
        before = getattr(self.step, "on", False)
        self.step.on = True
        try:
            yield
        finally:
            self.step.on = before

    def allowed(self, path):
        return getattr(self.step, "on", False) or not any(path.split("?")[0].startswith(e) for e in self.exclude)

    def send(self, method, path, session=None, headers=None, body=None, timeout=12, label=""):
        """PATH is sent as given. Returns a Response; status 0 means no answer."""
        if not self.allowed(path):  # the scope file forbids it, whoever asks
            return Response(0, [], b"", 0)
        self.open.wait(300)
        label = label or f"{method} {path.split('?')[0]}"
        with self.lock:
            if self.count >= self.max_requests or time.time() > self.deadline:
                raise Budget
            self.count += 1
            if label in self.fragile:
                return Response(0, [], b"", 0)
            born = self.restarts
            job = (method, path, session, headers, body)
            me = object()
            self.flying[me] = (time.time(), label, job)
            quiet = self.silent.get(label, 0)
            usual = self.slowest.get(label, 1.5)
        # Some programs just never answer a value they cannot handle, and waiting the full time for each
        # would use up the scan. Attacks that measure a delay keep the time they need.
        waits = b"sleep" in (path.encode("utf-8", "replace") + (body or b"")).lower() or b"delay" in (body or b"").lower()
        if quiet >= 2 and not waits:
            timeout = min(timeout, max(5, usual * 3) if quiet < 6 else max(1, min(usual * 3, 2)))
        elif quiet >= 8 or len(self.silent) > 1 and not waits:  # this program does it everywhere
            timeout = min(timeout, max(5, usual * 3))
        turn = session.turn if session else 0
        try:
            r = self._send(*job, timeout)
            if r.status == 429:
                r = self._slower(r, label, job, timeout)
            # Trying the login form, among other things, can end our own login. What is sent after that
            # only reaches the login page, and would count as an attack that was stopped.
            if (session and session.again and self.signed_out(r) and self.refused.get(label, 0) < 2
                    and session.again(turn)):
                r = self._send(*job, timeout)
                if self.signed_out(r):  # it refuses this user anyway
                    with self.lock:
                        self.refused[label] = self.refused.get(label, 0) + 1
            if r.status == 0:
                self._revive(born)
                if r.seconds >= timeout - 0.2 and self.restarts == born:
                    with self.lock:
                        self.silent[label] = quiet + 1
                    if quiet in (0, 9, 99):
                        self.tell(f"답이 오지 않음 ({quiet + 1}번째, {r.seconds:.0f}초): {label}")
            elif not waits:
                with self.lock:
                    self.slowest[label] = max(self.slowest.get(label, 0), r.seconds)
            return r
        finally:
            with self.lock:
                self.flying.pop(me, None)
                self.sent[label] = self.sent.get(label, 0) + 1
                self.recent.append((time.time(), label))

    def _slower(self, r, label, job, timeout):
        """Too many requests. When that is about everything and not about one login form, wait until the target listens again:
        what is sent before that proves nothing."""
        with self.lock:
            self.busy.add(label)
            if len(self.busy) < 4:
                return r
        if re.search(r"log-?in|sign-?in|auth|otp|verif|code|token|passw", label, re.IGNORECASE) and self._send("GET", "/").status != 429:
            return r  # a limit of its own, which some checks look for
        with self.fixing:
            a = self._send(*job, timeout)  # another thread may have waited already
            if a.status != 429:
                return a
            if self.forged is None:  # some count by an address that the sender chooses
                self.forged = False
                self.forged = self._send(*job, timeout).status == 429 and self._send(
                    *job[:3], {**(job[3] or {}), "X-Forwarded-For": "10.7.7.7"}, job[4], timeout).status not in (0, 429)
                self.tell("요청 수 제한이 있음: " + ("X-Forwarded-For 값을 바꾸면 풀려서 그렇게 보냄" if self.forged else "풀릴 때까지 기다리며 보냄"))
            if self.forged:
                return self._send(*job, timeout)
            self.open.clear()
            try:
                for _ in range(12):
                    told = r.header("retry-after") or r.header("ratelimit-reset") or r.header("x-ratelimit-reset")
                    pause = min(max(int(told), 1), 60) if re.fullmatch(r"\d{1,3}", told or "") else 6
                    if time.time() + pause > self.deadline:
                        return a
                    time.sleep(pause + 0.3)
                    self.paused += pause
                    a = self._send(*job, timeout)
                    if a.status != 429:
                        return a
                return a
            finally:
                self.open.set()

    @staticmethod
    def signed_out(r):
        """The answer someone gets who is not logged in."""
        return r.status == 401 or r.status in (301, 302, 303, 307) and bool(
            LOGIN_PAGE.search(r.header("location")))

    def burst(self, jobs, timeout=15):
        """Send several requests so that they arrive together: hold back the last byte of each."""
        jobs = [j for j in jobs if self.allowed(j[1])]
        if not jobs:
            return []
        with self.lock:
            if self.count + len(jobs) >= self.max_requests or time.time() > self.deadline:
                raise Budget
            self.count += len(jobs)
        ready, out = threading.Barrier(len(jobs)), [None] * len(jobs)

        def one(i, method, path, session, headers, body):
            h = {"User-Agent": AGENT, "Accept": "*/*", "Connection": "close",
                 "Content-Length": str(len(body or b"")), **self._login(session), **(headers or {})}
            conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
            try:
                conn.connect()
                conn.putrequest(method, path, skip_accept_encoding=True)
                for k, v in h.items():
                    conn.putheader(k, v)
                if body:
                    conn.endheaders(body[:-1])
                    ready.wait(10)
                    conn.send(body[-1:])
                else:
                    ready.wait(10)
                    conn.endheaders()
                r = conn.getresponse()
                out[i] = Response(r.status, r.getheaders(), r.read(MAX_BODY), 0)
            except (OSError, http.client.HTTPException, ValueError, threading.BrokenBarrierError) as exc:
                out[i] = Response(0, [], repr(exc).encode(), 0)
            finally:
                conn.close()

        threads = [threading.Thread(target=one, args=(i, *job)) for i, job in enumerate(jobs)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return out

    @staticmethod
    def _login(session):
        if not session:
            return {}
        cookie = "; ".join(f"{k}={v}" for k, v in session.cookies.items())
        return {**session.headers, **({"Cookie": cookie} if cookie else {})}

    def _send(self, method, path, session=None, headers=None, body=None, timeout=12):
        h = {"User-Agent": AGENT, "Accept": "*/*", "Connection": "close"}
        if self.forged:
            h["X-Forwarded-For"] = ".".join(["10", *(str(random.randint(1, 250)) for _ in range(3))])
        h.update({**self._login(session), **(headers or {})})
        start = time.time()
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=h)
            r = conn.getresponse()
            data = r.read1(1000) if self.hangup else r.read(MAX_BODY)
            return Response(r.status, r.getheaders(), data, time.time() - start)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            return Response(0, [], repr(exc).encode(), time.time() - start)
        finally:
            conn.close()

    def alive(self, tries=2):
        return any(self._send("GET", "/", timeout=5).status for _ in range(tries))

    def _restart(self):
        self.restarts += 1
        self.ask_restart()
        end = time.time() + 120
        time.sleep(2)
        while time.time() < end and not self.alive(1):
            time.sleep(1)
        self.after_restart()

    def renew(self, why, most=3):
        """Start the target again although it still opens its front page."""
        with self.fixing:
            if self.renewed_times >= most:
                return
            self.renewed_times += 1
            self.tell(why)
            self.open.clear()
            try:
                self._restart()
            finally:
                self.open.set()

    def _suspect(self, around):
        """It stopped, and none of the open requests does it alone. Some programs fall over a moment after they
        answered: leave out the request that was there most often, for how often it was sent at all."""
        for label in around - self.fragile:
            self.blame[label] = self.blame.get(label, 0) + 1
        worst = max(around - self.fragile, key=lambda x: (self.blame[x], -self.sent.get(x, 0)), default="")
        if worst and self.blame[worst] >= 3:
            self.fragile.add(worst)
            self.blame.clear()
            self.tell(f"대상이 자꾸 멈춰서 더 보내지 않음: {worst}")

    def _revive(self, born):
        """Restart a target that stopped answering and find the request that did it."""
        with self.fixing:
            if self.restarts != born or self.alive():
                return
            self.open.clear()
            try:
                with self.lock:
                    suspects = [x[1:] for x in sorted(self.flying.values(), key=lambda x: x[0])]
                    around = {x[0] for x in suspects} | {x for t, x in self.recent if time.time() - t < 8}
                self._restart()
                if not self.replay:
                    self.fragile |= {label for label, _ in suspects}
                    return
                for label, job in suspects:
                    if label in self.fragile:
                        continue
                    self._send(*job, timeout=5)
                    if not self.alive():
                        self.fragile.add(label)
                        self.culprits.append((label, job))
                        self._restart()
                        return
                self._suspect(around)
            finally:
                self.open.set()


@dataclass
class Req:
    """One thing the target accepts: a path template and its parameters."""

    method: str
    path: str  # template: /users/{username}
    path_params: dict = field(default_factory=dict)
    query: dict = field(default_factory=dict)
    body: dict | None = None
    kind: str = ""  # json | form | multipart
    source: str = ""  # openapi | page | request | code
    page: str = ""  # the page a form was found on
    renew: tuple = ()  # one-time fields to read from that page before every send
    headers: dict = field(default_factory=dict)  # a public key the page sends with it
    files: dict = field(default_factory=dict)  # form field -> (file name, type, content)
    packed: tuple = ()  # form fields that hold JSON; "data.name" in the body is the name inside data
    grabs: dict = field(default_factory=dict)  # field -> the text in front of its value in an answer before this one
    gql: str = ""  # a GraphQL operation; the body holds its variables
    field: str = ""  # its name, because every operation has the same address
    xml: str = ""  # the whole body, for requests that carry XML

    wrap: str = ""  # a SOAP envelope; the fields of the body go where it says FIELDS
    filled: bool = False  # the same request with something in every box

    came_from = ""  # the address in front of this one, for programs that look at the Referer

    @property
    def key(self):
        return f"{self.method} {self.path}" + (f" {self.field}" if self.field else "")

    @property
    def writes(self):
        if self.gql:
            return self.gql.startswith("mutation")
        return self.method not in ("GET", "HEAD", "OPTIONS")

    def points(self):
        out = [("path", k) for k in self.path_params] + [("query", k) for k in self.query]
        out += [("body", k) for k, v in (self.body or {}).items() if not isinstance(v, (dict, list))]
        return [(w, k) for w, k in out if k not in self.renew]

    def value(self, point):
        where, name = point
        src = {"path": self.path_params, "query": self.query, "body": self.body or {}}[where]
        return src.get(name)

    def build(self, point=None, value=None, body=None, raw=False):
        """(method, path, headers, body) with VALUE at POINT. RAW: do not encode the path value."""
        pp, q = dict(self.path_params), dict(self.query)
        b = dict(self.body) if self.body is not None else None
        if body is not None:
            b = {**(b or {}), **body}
        if point:
            {"path": pp, "query": q, "body": b if b is not None else {}}[point[0]][point[1]] = value
        if b:  # a new value every time, for names that must be unique
            b = {k: v.replace("{rand}", secrets.token_hex(4)) if isinstance(v, str) else v
                 for k, v in b.items()}
        for k in self.packed:
            inside = {x: v for x, v in b.items() if x.startswith(k + ".")}
            b = {**{x: v for x, v in b.items() if x not in inside},
                 k: json.dumps({x[len(k) + 1:]: v for x, v in inside.items()})}
        path = self.path
        for k, v in pp.items():
            path = path.replace("{" + k + "}", str(v) if raw else quote(str(v), safe=""))
        if q:
            path += ("&" if "?" in path else "?") + urlencode({k: v for k, v in q.items()}, doseq=True)
        headers, data = dict(self.headers), None
        if b is not None and self.method != "GET":
            if self.wrap:
                headers["Content-Type"] = "text/xml; charset=utf-8"
                data = self.wrap.replace("FIELDS", "".join(f"<{k}>{escape(str(v))}</{k}>" for k, v in b.items()))
            elif self.kind == "json" or self.gql:
                b = {"query": self.gql, "variables": b} if self.gql else b
                headers["Content-Type"], data = "application/json", json.dumps(b)
            elif self.kind == "multipart" or self.files:
                mark = "rpboundary7d1"
                data = "".join(f'--{mark}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
                               for k, v in b.items()).encode()
                for k, (name, ctype, content) in self.files.items():
                    data += (f'--{mark}\r\nContent-Disposition: form-data; name="{k}"; filename="{name}"'
                             f"\r\nContent-Type: {ctype}\r\n\r\n").encode() + content + b"\r\n"
                data += f"--{mark}--\r\n".encode()
                headers["Content-Type"] = f"multipart/form-data; boundary={mark}"
            else:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                data = urlencode(b, doseq=True)
            data = data.encode() if isinstance(data, str) else data
        elif self.xml:
            data = self.xml.encode()
            headers.setdefault("Content-Type", "application/xml")
        return self.method, path, headers, data

    def send(self, client, session=None, point=None, value=None, body=None, raw=False,
             headers=None, timeout=12):
        if self.renew:
            session, fresh = self.renewed(client, session)
            body = {**fresh, **(body or {})}
            if point and point[1] in body:
                del body[point[1]]
        method, path, h, data = self.build(point, value, body, raw)
        return client.send(method, path, session, {**h, **(headers or {})}, data, timeout, self.key)

    def renewed(self, client, session):
        """Open the page of the form like a browser: a new token, and the cookie it belongs to."""
        from .surface import Page

        s, found = session, {}
        # the page may show the form only to visitors, while any page with a token of this login would do
        known = [client.token_pages.get(k) for k in self.renew]
        first = client.token_pages.get(self.key)
        for page in dict.fromkeys(p for p in (first, self.page, self.path, *known) if p and "{" not in p):
            a = client.send("GET", page, s)
            s = Session(s.name if s else "anonymous", dict(s.headers) if s else {},
                        {**(s.cookies if s else {}), **cookies(a)})
            for f in Page(a.text).forms:
                found.update({k: v for k, (v, _) in f["fields"].items() if k in self.renew and v and k not in found})
            client.token_pages.update(dict.fromkeys(set(found) - set(client.token_pages), page))
            if len(found) == len(self.renew):
                client.token_pages[self.key] = page
                break
        return s or Session(), found

    def ready(self, client, session=None):
        """The session in which this can be sent."""
        return session

    def show(self, point=None, value=None, body=None, session=None):
        """The request as text, for the report. Credentials are not shown."""
        method, path, h, data = self.build(point, value, body)
        lines = [f"{method} {path}"]
        if session and not session.anonymous:
            lines.append(f"(로그인: {session.name})")
        lines += [f"{k}: {v}" for k, v in h.items()]
        if data:
            lines += ["", data.decode("utf-8", "replace")[:1500]]
        return "\n".join(lines)
