"""Shared state of one scan: accounts, the attack surface, what was tested, what was proved."""

import itertools
import json
import re
import secrets
import threading
import time
import traceback
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urljoin, urlsplit

from .catalog import CHECKS, WRITING
from .client import Budget, Req, Response, Session
from .inside import Inside
from .surface import (
    ANTI_FORGERY,
    DANGER,
    FILLED,
    Page,
    changes_password,
    guess,
    one_time,
    read_page,
    whose_role,
)

COLLECTOR = "http://collector:8080"
HITS = "/tmp/rp-hits"
TOKEN = "{rp-token}"
JWT = re.compile(r"eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*")
STARTING = re.compile(r"(?i)\b(install|setup|maintenance)\b")
LEAVE = re.compile(r"(log|sign)[-_ ]?(out|off)\b|로그아웃", re.IGNORECASE)
REGISTER = re.compile(r"regist|sign-?up|/join$|/users/?$|/accounts?/?$", re.IGNORECASE)
LOGIN = re.compile(r"log-?in|sign-?in|/session/?$|/auth(enticate)?/?$|/token/?$", re.IGNORECASE)
WHO = re.compile(r"^(id|_id|uid|user_?id|username|user|login|email|name)$", re.IGNORECASE)


CALLS = re.compile(r"XMLHttpRequest\s*\(|\bfetch\s*\(|\$\.(ajax|get|post|getJSON)\s*\(|getJSON\s*\(|axios", re.IGNORECASE)
REACTS = re.compile(r"\son(click|change|keyup|input)\s*=", re.IGNORECASE)


FOLDER_SERVER = re.compile(r"apache|nginx|iis|httpd", re.IGNORECASE)  # these add the slash that a folder lacks


def shape_of(path, route=""):
    """Pages that differ only in a number are one page, unless each is a program: step1.php, step2.php. ROUTE is
    the part after the question mark that chooses the page."""
    path = path.split("?")[0] + route
    return path if re.search(r"\.(php|jspx?|aspx?|do|cgi|action)$", path) else re.sub(r"\d+", "0", path)


def set_cookies(session, response):
    for raw in response.all("set-cookie"):
        try:
            jar = {k: m.value for k, m in SimpleCookie(raw).items()}
        except CookieError:
            jar = {}
        if not jar:  # PHP programs also use names like user[name]
            name, _, value = raw.split(";")[0].partition("=")
            jar = {name.strip(): value.strip()} if name.strip() else {}
        session.cookies.update(jar)


def find_token(data):
    """An access token in a login response."""
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, str) and len(v) >= 16 and re.search(r"token|jwt|access|^authorization$", k, re.IGNORECASE):
                return v
        for v in data.values():
            if (t := find_token(v)):
                return t
    if isinstance(data, str) and JWT.fullmatch(data):
        return data
    return None


def dig(data, path):
    for part in path.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    return data


def broken(answer):
    """Not a refusal: the program behind the page does not work any more."""
    return answer.status == 0 or answer.status >= 500 or answer.seconds > 5


LANE = threading.local()  # which worker of a pool this thread is


class Account:
    """How to log in as one user, again and again: tokens can be short-lived."""

    def __init__(self, name, login, setup=(), ids=None, token="", header="Authorization",
                 prefix="Bearer ", storage=None, role="user", max_age=40, in_pages=False,
                 cookies=None, headers=None):
        self.name, self.login, self.setup, self.role = name, login, list(setup), role
        self.ids, self.token_path = dict(ids or {}), token
        self.header, self.prefix, self.storage = header, prefix, storage or []
        self.max_age, self.at, self.session = max_age, 0, None
        self.last = None
        self.also = []  # logins of single parts of the program, sent right after the main one
        self.ui = None
        self.repeated = 0
        self.in_pages = in_pages  # the browser sends the header too, as an embedding page would
        self.cookies = dict(cookies or {})  # sent along from the start
        self.headers = dict(headers or {})  # an API key: there is no login at all
        self.lock = threading.Lock()
        self.wide = False  # may several logins of this account be used side by side?
        self.lanes = {}  # worker -> (its login, the login of everybody at that time)
        self.written = False  # do its steps come from the scope file?

    def start(self, client):
        if not self.written:
            return self._start(client)
        with client.written():
            return self._start(client)

    def _start(self, client):
        if self.login.kind == "form" and not self.login.renew:  # does the form carry a one-time value?
            for f in Page(client.send("GET", self.login.path).text).forms:
                once = one_time(f)
                if once and any("pass" in k.lower() for k in f["fields"]):
                    self.login.page, self.login.renew = self.login.path, once
                    self.login.body = {**{k: v for k, (v, kind) in f["fields"].items()
                                          if kind in ("hidden", "submit") and k not in once}, **self.login.body}
        for step in self.setup:
            step.send(client)
        return self.get(client)

    def enter(self, client, body=None):
        """Log in now. Returns (session or None, response)."""
        if not self.written:
            return self._enter(client, body)
        with client.written():
            return self._enter(client, body)

    def _enter(self, client, body):
        s = Session(self.name, ids=dict(self.ids), cookies=dict(self.cookies))
        login = self.login
        if self.headers:
            s.headers.update(self.headers)
            s.in_pages = self.in_pages
            return s, login.send(client, s)
        if login.renew:
            s, fresh = login.renewed(client, s)
            s.ids, login = dict(self.ids), clone(login, {**login.body, **fresh})
            login.renew = ()
        r = login.send(client, s, body=body)
        set_cookies(s, r)
        s.password = str(next((v for k, v in (login.body or {}).items() if "pass" in k.lower()), ""))
        data = r.json()
        # some answer with nothing but the token
        token = dig(data, self.token_path) if self.token_path else find_token(data if data is not None else r.text.strip())
        if token:
            s.headers[self.header] = self.prefix + str(token)
            s.in_pages = self.in_pages
            s.storage = {k: token for k in self.storage}
            for k in self.storage:
                s.cookies.setdefault(k, token)
            if self.ui:  # what the page stored when we logged in through its form
                for box, kept in zip((s.storage, s.tab, s.cookies), self.ui, strict=True):
                    box.update({k: v.replace(TOKEN, token) for k, v in kept.items()
                                if k not in s.cookies or box is not s.cookies})
        last = lambda path: path.rstrip("/").rsplit("/", 1)[-1]
        back = r.status in range(300, 400) and last(urlsplit(r.header("location")).path) == last(self.login.path)  # the login page again
        if back and r.all("set-cookie"):  # some send everybody back there, and show a different page once the login was good
            there = client.send("GET", self.login.path, s)
            back = not there.ok or bool(re.search(r"type=[\"']?password", there.text, re.IGNORECASE))
        # PHP programs often print the login form below a redirect that says the login was good
        again = r.status < 300 and "html" in r.kind and re.search(r"type=[\"']?password", r.text, re.IGNORECASE)
        if again and r.all("set-cookie") and LEAVE.search(r.text):  # some pages keep the form in a corner
            again = LEAVE.search(client.send("GET", self.login.path).text)
        good = r.status in range(200, 400) and (token or not back and not again and (
            r.all("set-cookie") or self.login.renew and r.status >= 300))
        for more in self.also if good else ():
            set_cookies(s, more.send(client, s))
        return (s if good else None), r

    def learn_ui(self, client, browser, pages):
        """Log in the way a person does, so pages behind the login work in the browser too."""
        body = self.login.body or {}
        pw = next((v for k, v in body.items() if "pass" in k.lower()), None)
        who = next((v for k, v in body.items() if "pass" not in k.lower() and isinstance(v, str)), None)
        s = self.get(client)
        if not (pw and who and s):
            return False
        for path in pages:
            ui = Session()
            if browser.login(path, (who, pw), ui):
                # a page may keep it alone or inside a larger piece of JSON
                token = next((m.group() for box in (ui.storage, ui.tab, ui.cookies)
                              for v in box.values() if (m := JWT.search(v))), None)
                self.ui = [{k: v.replace(token, TOKEN) if token else v for k, v in box.items()}
                           for box in (ui.storage, ui.tab, ui.cookies)]
                self.at = 0
                return True
        return False

    def get(self, client):
        with self.lock:
            if self.session is None or time.time() - self.at > self.max_age:
                s, self.last = self.enter(client)
                if s is None and self.session and broken(self.last) and broken(self.enter(client)[1]):
                    client.renew("전에 되던 로그인이 멈춤. 화면은 열리지만 뒤쪽 프로그램이 고장 난 것으로 보고 다시 켬")
                    s, self.last = self.enter(client)
                if s:
                    self.session, self.at = s, time.time()
                    s.again = lambda turn: self.repeat(client, s, turn)
            main = self.session
        n = getattr(LANE, "n", 0)
        return self.lane(client, n, main) if n and self.wide and main else main

    def lane(self, client, n, main):
        """PHP answers one request of a login at a time, so every worker gets a login of its own."""
        own, since = self.lanes.get(n, (None, None))
        if since is not main:
            own = self.enter(client)[0]
            if own is None:
                return main
            own.again = lambda turn: self.repeat(client, own, turn)
            self.lanes[n] = own, main
        return own

    def widen(self, client, pages):
        """Allow several logins at once if the first one lives on after the second."""
        s = self.get(client)
        if not s or s.headers or not any("PHPSESSID" in k.upper() for k in s.cookies):
            return

        def said(path, who):
            a = client.send("GET", path, who)
            return a.status, norm(a.text)

        for path in pages[:20]:
            before = said(path, s)
            if before[0] == 200 and before == said(path, s) != said(path, None):
                self.wide = bool(self.enter(client)[0]) and said(path, s) == before
                return

    def repeat(self, client, session, turn):
        """This login ended before its time. Everyone who holds the session gets the new credentials."""
        with self.lock:
            if session.turn != turn:  # another thread was faster
                return True
            s, _ = self.enter(client)
            if s is None:
                return False
            session.cookies, session.headers = s.cookies, s.headers
            session.storage, session.tab = s.storage, s.tab
            session.turn += 1
            self.repeated += 1
            if self.session is session:
                self.at = time.time()
            return True


class Scan:
    def __init__(self, client, surface, browsers, job, log):
        self.client, self.surface, self.browsers = client, surface, browsers
        self.job, self.log = job, log
        self.canary = job["canary"]  # {"text_path", "secret", "image_path", "pixels"}
        self.deny = set(job.get("deny", []))
        self.accounts, self.findings = [], {}
        self.tested = defaultdict(set)
        self.skipped = {}
        self.browse_until = float("inf")
        self.menus_used = set()
        self.same_errors = {}  # words of an error page -> how many requests showed it
        self.inside = Inside(self)
        self.folders = set()
        self.until, self.cut = float("inf"), 0  # when the present part of the scan must end, and what it left out
        self.walled = {}  # request -> status of its normal answer
        self.pending = {}  # token -> what to report if it comes back
        self.lock = threading.RLock()
        self.serial = threading.Lock()
        self.base_cache = {}
        self.tag = secrets.token_hex(3)

    @property
    def browser(self):
        if time.time() > self.client.deadline:  # looking at pages counts too, not only the requests we send ourselves
            raise Budget
        return self.browsers.get()

    def each_page(self, fn, items, workers=4):
        """Like pool, for work that needs a browser: each thread gets its own."""
        items = list(items)
        parts = [items[i::workers] for i in range(workers)]

        def work(part):
            try:
                for x in part:
                    if time.time() > self.client.deadline:
                        raise Budget
                    if time.time() > self.until:
                        self.cut += 1
                        continue
                    try:
                        fn(self, *x) if isinstance(x, tuple) else fn(self, x)
                    except Budget:
                        raise
                    except Exception:  # noqa: BLE001 - one broken check must not end the scan
                        self.log(f"내부 오류 {fn.__name__}: {traceback.format_exc()[-400:]}")
            finally:
                self.browsers.drop()

        with ThreadPoolExecutor(workers) as ex:
            list(ex.map(work, [p for p in parts if p]))

    def crawl(self, session, starts, limit, press=True, known=()):
        """Visit pages breadth first, several at a time. KNOWN pages were read before and say the same again."""
        seen, shapes, queue, left, closed = set(), {}, list(starts), [], []
        lock = threading.Lock()
        while queue and len(seen) < limit and time.time() < self.browse_until:
            batch, more = [], []
            for path in queue:
                shape = shape_of(path, self.surface.route(path))
                if path in seen or path in known or shapes.get(shape, 0) >= 3 or DANGER.search(path) \
                        or len(seen) >= limit:
                    continue
                seen.add(path)
                shapes[shape] = shapes.get(shape, 0) + 1
                batch.append(path)

            def look(scan, path, more=more):
                if time.time() > scan.browse_until:  # the rest is read without a browser, which is much faster
                    closed.append(path)
                    return
                found = scan.browser.visit(scan.surface, path, session, press)
                with lock:
                    if found is None:  # not read: the queue without a browser gets it
                        closed.append(path)
                    more += found or []

            self.each_page(look, batch)
            queue = more
            left += more
        for path in self.surface.slashed & seen:
            self.is_folder(path, self.client.send("GET", path, session))
        for path in closed:
            seen.discard(path)
            shapes[shape_of(path, self.surface.route(path))] -= 1
        return len(seen) + self.skim(session, [*closed, *(p for p in left if p not in seen)], shapes, press, read={*seen, *known})

    def skim(self, session, queue, shapes, writes=True, limit=300, read=()):
        """The pages the browser had no room for, and what menus lead to: read them without a browser. READ are the
        pages this user has opened; what a visitor was shown before logging in may have been the login page."""
        seen, tried, calling, kinds = set(), set(), [], {}
        waiting, folders = {}, self.folders  # a number at the end may name a record (one page) or a folder (each is another)

        offered = set()  # each only once: some are never read, and the loop must end

        def unread():
            """Pages a click led to: their forms have not been read yet."""
            new = [r.path for r in list(self.surface.reqs.values()) if r.method == "GET" and not r.path_params
                   and r.source == "request" and r.path not in {*seen, *offered, *read}]
            offered.update(new)
            return new

        queue = [*queue, *unread()]
        while queue or set(self.surface.menus) - tried:
            for key in sorted(set(self.surface.menus) - tried):
                tried.add(key)
                same = bool(session), tuple(self.surface.menus[key][2])  # the same menu is printed on every page
                if same in self.menus_used:
                    continue
                self.menus_used.add(same)
                if key[0] == "GET" or writes:
                    queue += self.choose(session, key)
            batch, more = [], []
            # one of every kind first: sixty lessons of one form must not use up the room for the rest
            turn, order = {}, []
            for path in dict.fromkeys(p.split("#")[0] for p in queue):
                kind = re.sub(r"\d+", "0", shape_of(path, self.surface.route(path)))
                turn[kind] = turn.get(kind, 0) + 1
                order.append((turn[kind], path, kind))
            for _, path, kind in sorted(order, key=lambda x: x[0]):
                if kinds.get(kind, 0) >= (100 if shape_of(path, self.surface.route(path)) in folders else 25):
                    continue
                shape = shape_of(path, self.surface.route(path))
                if path in seen or path in read or DANGER.search(path) or len(seen) >= limit:
                    continue
                if shapes.get(shape, 0) >= 3 and shape not in folders:
                    waiting.setdefault(shape, []).append(path)
                    continue
                seen.add(path)
                shapes[shape] = shapes.get(shape, 0) + 1
                kinds[kind] = kinds.get(kind, 0) + 1
                batch.append(path)

            def look(scan, path, more=more):
                a = scan.client.send("GET", path, session)
                to = urljoin(scan.client.base + path, a.header("location")) if a.status in range(300, 400) else ""
                self.is_folder(path, a)
                if to.startswith(scan.client.base + "/") and not DANGER.search(to):
                    scan.surface.add_url("GET", to)  # its address may carry values of its own
                    more.append(to[len(scan.client.base):])
                if a.ok and "html" in a.kind:
                    here = path.split("?")[0] + scan.surface.route(path)
                    more += read_page(scan.surface, scan.client.base, here, a.text)
                    if path not in scan.surface.pages:
                        scan.surface.pages.append(path)
                    scan.surface.add_url("GET", scan.client.base + path)
                    # pages that surely call something come before those that only react to a click
                    calling.append((not CALLS.search(a.text), not REACTS.search(a.text), path))

            self.pool(look, batch)
            queue = more + unread()
            queue += [p for shape in folders for p in waiting.pop(shape, ())]
        # only a browser shows what a page's own scripts ask for
        end = min(time.time() + min(100, self.job["seconds"] / 5), max(time.time() + 15, self.browse_until))

        def use(scan, path):
            if time.time() < end:
                scan.browser.visit(scan.surface, path, session, writes)

        self.each_page(use, [path for _, _, path in sorted(calling)][:120])
        return len(seen)

    def is_folder(self, path, answer):
        """Remember addresses with a number that a web server treats as folders: each has a program of its own."""
        if path[-1].isdigit() and urlsplit(answer.header("location")).path == path + "/" \
                and FOLDER_SERVER.search(answer.header("server")):
            self.folders.update((shape_of(path), shape_of(path + "/")))

    def choose(self, session, key, limit=250):
        """Send a form once for each of its choices. A menu answers with an address of its own."""
        (method, path, name), (page, values, choices) = key, self.surface.menus[key]
        out, choices = [], [c for c in choices if not DANGER.search(c)]

        def one(scan, choice):
            u = urlsplit(path)
            q = {**values, name: choice}
            r = Req(method, u.path, {}, q if method == "GET" else {}, None if method == "GET" else q, "form", page=page)
            to = r.send(scan.client, session).header("location")
            url = urljoin(scan.client.base + u.path, to)
            if to and url.startswith(scan.client.base + "/"):
                out.append(url[len(scan.client.base):])

        self.pool(one, choices[:3])
        if len(set(out)) > 1:  # different choices, different pages
            self.pool(one, choices[3:limit])
        return sorted(set(out)) if len(set(out)) > 1 else []

    def explore(self, session, path, seconds, limit=300):
        """Pages with a menu that is not made of links: follow each entry, and menus inside menus."""
        leads = self.browser.menu(path, session)
        queue, done, end = [[x] for x in leads if len(leads) > 2], 0, time.time() + seconds
        news = [len(self.surface.reqs), 0]  # requests known, menu entries since the last new one

        def follow(scan, i, more):
            if time.time() > end or news[1] > 24:  # the menu shows nothing we have not seen
                return
            more[i] = scan.browser.explore(scan.surface, path, queue[i], session)
            with scan.lock:
                fresh = len(scan.surface.reqs) > news[0] or bool(more[i])
                news[:] = [len(scan.surface.reqs), 0 if fresh else news[1] + 1]

        while queue and done < limit and time.time() < end and news[1] <= 24:
            queue, more = queue[:limit - done], {}
            done += len(queue)
            self.each_page(follow, [(i, more) for i in range(len(queue))])
            # The first of the entries that differ only in a number says most, and a label that every
            # submenu repeats ("Help") says least.
            chains, kinds, common = [c for i in sorted(more) for c in more[i]], {}, {}
            for chain in chains:
                common[chain[-1]] = common.get(chain[-1], 0) + 1
            queue = []
            for chain in chains:
                kind = (*chain[:-1], re.sub(r"\d+", "0", chain[-1]))
                kinds[kind] = kinds.get(kind, 0) + 1
                dull = common[chain[-1]] > 3 and not re.search(r"\d", chain[-1])
                queue.append((kinds[kind] + 3 * dull, len(queue), chain))
            queue = [c for _, _, c in sorted(queue)]
        return done

    # -- accounts

    def restarted(self):
        """The target lost its data: prepare it again and log in again on next use."""
        self.log("대상이 멈춰서 다시 켬")
        steps = [make_req(s) for s in self.job.get("setup", [])]
        for step in steps + [s for a in self.accounts for s in a.setup]:
            method, path, h, body = step.build()
            self.client._send(method, path, None, h, body)
        for a in self.accounts:
            a.at = 0

    def report_hangs(self):
        bad = self.client.culprits
        for i, (label, (method, path, _, h, body)) in enumerate(bad[:5]):
            more = "" if i or len(bad) <= 5 else (f" 이런 요청이 모두 {len(bad)}개라 다섯 개만 따로 적습니다. 나머지: "
                                                  + ", ".join(x for x, _ in bad[5:40]))
            self.found("hang", label, "이 요청 하나로 대상 전체가 응답을 멈춰 다시 켜야 했습니다. 다시 켠 "
                       "뒤 같은 요청을 보내자 또 멈췄습니다." + more,
                       f"{method} {path}\n" + "\n".join(f"{k}: {v}" for k, v in (h or {}).items())
                       + ("\n\n" + body.decode("utf-8", "replace")[:600] if body else ""))
        if not self.client.culprits and self.client.count:
            self.mark("hang", "보낸 모든 요청")

    def settle(self, longest=60, pause=1.5):
        """A program may answer before its database does, and send everybody to its installer until then."""
        end, before = time.time() + longest, None
        while time.time() < end:
            a = self.client.send("GET", "/")
            now = a.status, a.header("location").split("?")[0]
            early = a.status == 0 or a.status >= 500 or a.status in range(300, 400) and STARTING.search(now[1])
            if now == before and not early:
                return
            before = now
            time.sleep(pause)

    def setup_accounts(self):
        for a in self.job.get("accounts", []):
            self.accounts.append(make_account(a))
            self.accounts[-1].written = True
        for a in list(self.accounts):
            if a.start(self.client) is None:
                self.surface.notes.append(f"'{a.name}' 계정으로 로그인하지 못함"
                                          f" (응답 {a.last.status if a.last else '-'})")
                self.accounts.remove(a)

    def auto_accounts(self):
        """No accounts in the scope file: sign up two of our own if the target allows it."""
        posts = [r for r in self.surface.reqs.values() if r.method == "POST" and r.body]
        has_pw = [r for r in posts if any("pass" in k.lower() for k in r.body)]
        reg = next((r for r in has_pw if REGISTER.search(r.path)), None)
        login = next((r for r in has_pw if LOGIN.search(r.path)), None)
        if not (reg and login):
            return
        made = [self.person(reg, login, f"rp{x}{self.tag}", f"시험 계정 {x.upper()}") for x in "ab"]
        if all(a.start(self.client) for a in made):
            self.accounts = made
            self.surface.notes.append(f"{reg.key}로 시험 계정 두 개를 직접 만듦")

    def person(self, reg, login, who, name):
        """An account of our own: REG and LOGIN with WHO filled in."""
        values = {}
        for k, v in {**reg.body, **login.body}.items():
            low = k.lower()
            if "mail" in low:
                values[k] = f"{who}@example.com"
            elif "pass" in low:
                values[k] = f"Rp-{self.tag}-1234"
            elif re.search(r"user|name|login|^id$", low):
                values[k] = who
            else:
                values[k] = v
        return Account(name, clone(login, {k: values[k] for k in login.body}),
                       [clone(reg, {k: values[k] for k in reg.body})],
                       {k: v for k, v in values.items() if WHO.match(k)})

    def spare(self):
        """A brand-new account, for attacks that use something up. None if we cannot sign up."""
        a = next(iter(self.users()), None)
        if a is None or not a.setup or not a.setup[0].body or not REGISTER.search(a.setup[0].path):
            return None
        new = self.person(a.setup[0], a.login, "rps" + secrets.token_hex(4), "새 시험 계정")
        new.token_path, new.header, new.prefix = a.token_path, a.header, a.prefix
        return new if new.start(self.client) else None

    def use_accounts(self):
        """Give login and sign-up requests values that work, so attacks on them get through."""
        a = next(iter(self.users()), None)
        if a is None:
            return
        for r in [a.login, *a.setup[:1]]:
            if r.body:
                self.surface.add(clone(r, r.body))
        for r in self.surface.reqs.values():
            if r.key == a.login.key and r.body is not None:
                r.body = dict(a.login.body)
            elif a.setup and r.key == a.setup[0].key and a.setup[0].body:
                r.body = {k: "rp{rand}@example.com" if "mail" in k.lower() else
                          "rp{rand}" if re.search(r"user|name|login", k, re.IGNORECASE) else v
                          for k, v in a.setup[0].body.items()}
                r.kind = a.setup[0].kind

    def users(self):
        return [a for a in self.accounts if a.role != "admin"]

    def me(self):
        """The session for ordinary attacks: the first account, or nobody. An administrator will do when there is no one
        else: most of such a program is behind the login."""
        u = self.users() or self.accounts
        return u[0].get(self.client) if u else None

    def asset(self, path):
        """A script or another file the pages load. Those of the program itself may need the login."""
        a = self.client.send("GET", path)
        if (not a.ok or "json" in a.kind or "html" in a.kind) and self.accounts:
            mine = self.client.send("GET", path, self.me())
            a = mine if mine.ok else a
        return a

    def own(self, name=""):
        """What the first account is called, in the words it signed up and logs in with. The value of the
        field NAME comes first."""
        a = next(iter(self.users() or self.accounts), None)
        said = [*(a.ids.items() if a else ()), *((a.login.body or {}).items() if a and a.login else ()),
                *((k, v) for s in (a.setup if a else ()) for k, v in (s.body or {}).items())]
        said = [(k, str(v)) for k, v in said if WHO.search(k) and v and "{rand}" not in str(v)]
        return list(dict.fromkeys([v for k, v in said if k.lower() == name.lower()] + [v for _, v in said]))

    # -- bookkeeping

    def baseline(self, r):
        """The normal answer to R as the ordinary user (cached). Status 0: not to be sent."""
        if changes_password(r):
            return Response(0, [], b"", 0)
        with self.lock:
            hit = self.base_cache.get((r.key, r.filled))
        if hit is None:
            hit = r.send(self.client, self.me())
            made_up = [k for k, v in r.query.items() if v == FILLED]
            if hit.status >= 400 and made_up:  # an optional field that does not take just any word
                for value in ("", "1"):
                    q = clone(r, r.body, {**r.query, **dict.fromkeys(made_up, value)})
                    a = q.send(self.client, self.me())
                    if a.ok:
                        hit, r.query = a, q.query
                        break
            if hit.status == 422 and r.source == "openapi" and r.query:
                # it checks every field before it does anything: one that takes no made-up value is better left out
                bad = [k for k in r.query if r.query[k] == guess(k) and re.search(rf'"query",\s*"{re.escape(k)}"', hit.text)]
                q = clone(r, r.body, {k: v for k, v in r.query.items() if k not in bad})
                a = q.send(self.client, self.me()) if bad else hit
                if a.status not in (0, 422):
                    hit, r.query = a, q.query
            if hit.status in (403, 404):
                hit = self.other_record(r) or hit
            with self.lock:
                self.base_cache[r.key, r.filled] = hit
        return hit

    def other_record(self, r, most=4):
        """The record we asked for may be the odd one out, such as a private project that has no members page. Ask for another."""
        for part in ("path_params", "query"):
            for k, now in list(getattr(r, part).items()):
                if not re.search(r"(?i)(^|[_-])(id|uuid|slug)$|[a-z]I[dD]$", k):
                    continue
                known = [v for q in list(self.surface.reqs.values()) for at in (q.path_params, q.query) for n, v in at.items() if n == k]
                known += self.surface.values.get(k.lower(), []) + (["1", "2"] if str(now).isdigit() else [])
                for v in [v for v in dict.fromkeys(map(str, known)) if v not in (str(now), "", FILLED)][:most]:
                    q = clone(r, r.body)
                    setattr(q, part, {**getattr(r, part), k: v})
                    q.page = re.sub(rf"(?<=[/=]){re.escape(str(now))}(?=[/?&#]|$)", v, r.page)  # the form is on the page of that record
                    a = q.send(self.client, self.me())
                    if a.status in range(200, 400):
                        setattr(r, part, getattr(q, part))
                        r.page = q.page
                        return a
        return None

    def where(self, r, point=None):
        return r.key + (f" [{point[0]}:{point[1]}]" if point else "")

    def mark(self, check, where):
        with self.lock:
            self.tested[check].add(where)

    def reach(self, check, r, where):
        """Count WHERE as tested only if the normal request works. Behind an error or a login
        wall the attack is still sent, but an unchanged answer there proves nothing."""
        normal = self.baseline(r)
        said = normal.json() if normal.ok else None
        # some APIs say "no" with a 200
        refused = isinstance(said, dict) and (said.get("ok") is False or said.get("success") is False)
        walled = r.method == "GET" and self.users() and self.client.signed_out(normal)
        if normal.status in range(200, 400) and not refused and not walled:
            self.mark(check, where)
        else:
            self.skipped.setdefault(check, "정상 요청이 오류나 권한 확인에 막혀 공격이 닿았는지 알 수 "
                                           "없음")
            with self.lock:
                self.walled[r.key] = self.baseline(r).status

    def skip(self, check, why):
        self.skipped[check] = why

    def found(self, check, where, proof, request="", response="", severity="", shot="", title=""):
        with self.lock:
            self.tested[check].add(where)
            key = (check, where)
            if key in self.findings:
                return
            self.findings[key] = {
                "check": check, "where": where, "proof": proof, "request": request[:4000],
                "response": response[:1500], "severity": severity or CHECKS[check].severity,
                "title": title or CHECKS[check].title, "screenshot": shot}
            self.log(f"  ! {CHECKS[check].title}: {where}")

    def has(self, check, where):
        return (check, where) in self.findings

    def token(self, check, where, proof, request, severity=""):
        """A one-time mark. If the target calls the collector with it, that is the proof."""
        t = "rp" + secrets.token_hex(6)
        with self.lock:
            self.pending[t] = (check, where, proof, request, severity)
        return t

    def collect(self):
        try:
            with open(HITS, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            return
        for t, (check, where, proof, request, severity) in list(self.pending.items()):
            if t in text:
                line = next(ln for ln in text.splitlines() if t in ln)
                self.found(check, where, proof, request, f"수신 서버 기록: {line}", severity)

    def pool(self, fn, items, workers=8):
        def safe(x):
            if time.time() > self.until:
                self.cut += 1
                return
            try:
                fn(self, *x) if isinstance(x, tuple) else fn(self, x)
            except Budget:
                raise
            except Exception:  # noqa: BLE001 - one broken check must not end the scan
                self.log(f"내부 오류 {fn.__name__}: {traceback.format_exc()[-400:]}")
        numbers = itertools.count()
        with ThreadPoolExecutor(workers, initializer=lambda: setattr(LANE, "n", next(numbers))) as ex:
            list(ex.map(safe, items))

    def safe(self):
        """Every request except those that would change a test account's password."""
        return [r for r in list(self.surface.reqs.values()) if not changes_password(r)]

    def points(self, live=True):
        """Every (request, point) whose normal request gets an answer."""
        out = []
        for r in self.safe():
            status = self.baseline(r).status
            # a page sends it, so it is there: "not found" is about the value we made up
            used = status == 404 and r.source in ("page", "request") and (r.query or r.body)
            if live and not r.path_params and status in (0, 404, 405) and not used:
                continue
            out += [(x, p) for x in (r, *self.filled(r)) for p in r.points()]
        return out

    def filled(self, r):
        """A form sent empty by a click often skips the work behind it, and one with every box filled may take
        another way through the program. So such a request is attacked both ways."""
        if r.method == "GET":  # an empty filter is not looked at: ?field=&value=
            empty = {k: guess(k) for k, v in r.query.items() if v == ""}
            if not empty or not self.baseline(r).ok:
                return []
            x = clone(r, r.body, {**r.query, **empty})
            x.filled = True
            return [x] if self.baseline(x).status not in (0, 404) and norm(self.baseline(x).text) != norm(self.baseline(r).text) else []
        nobody = whose_role(r.body or {})
        blank = {k: guess(k) for k, v in (r.body or {}).items() if v == "" and k not in nobody and not ANTI_FORGERY.search(k)}
        if not blank and r.kind == "form":  # the browser typed in every box: once with only what was chosen
            typed = [k for k, v in (r.body or {}).items() if str(v).split(" ")[0] == FILLED]
            blank = dict.fromkeys(typed, "") if len(typed) < len(r.body or {}) else {}
        if not blank or not self.baseline(r).ok:
            return []
        x = clone(r, {**r.body, **blank})
        x.filled = True
        a = self.baseline(x)
        return [x] if a.ok and norm(a.text) != norm(self.baseline(r).text) else []

    def report(self):
        checks = []
        for cid in CHECKS:
            n = len(self.tested.get(cid, ()))
            hits = sum(1 for k in self.findings if k[0] == cid)
            status = "confirmed" if hits else "held" if n else "untested"
            why = "" if n else self.skipped.get(cid) or (
                "점검 범위에서 자료 변경을 금지함" if cid in WRITING and "write" in self.deny
                else "이 공격을 넣을 곳을 찾지 못함")
            checks.append({"id": cid, "status": status, "tested": n, "found": hits,
                           "reason": why, "where": sorted(self.tested.get(cid, ()))})
        return {"checks": checks, "findings": list(self.findings.values())}


def clone(r, body, query=None):
    return replace(r, path_params=dict(r.path_params), query=dict(r.query if query is None else query),
                   body=dict(body) if body is not None else None, headers=dict(r.headers), files=dict(r.files), filled=False)


def make_account(a):
    """An entry of accounts in the scope file -> Account"""
    login = make_req(a.get("login") or {"get": "/", "json": {}})
    return Account(a["name"], login, [make_req(s) for s in a.get("setup", [])],
                   a.get("ids"), a.get("token", ""), a.get("header", "Authorization"),
                   a.get("prefix", "Bearer "), a.get("storage"), a.get("role", "user"),
                   in_pages=a.get("in_pages", False), cookies=a.get("cookies"),
                   headers=a.get("headers"))


def make_req(d):
    """{"post": "/login", "json": {...}} -> Req. "files": {"doc": {"name", "type", "text"}} go along with a form."""
    files = {k: (f["name"], f.get("type", "text/plain"), f["text"].encode()) for k, f in (d.get("files") or {}).items()}
    if files:
        d = {"form": {}, **d}
    method = next(k for k in ("get", "post", "put", "patch") if k in d)
    kind = "json" if "json" in d else "form" if "form" in d else ""
    return Req(method.upper(), d[method], {}, {}, dict(d[kind]) if kind else None, kind, "scope",
               d.get("page", ""), tuple(d.get("renew") or ()),
               headers=dict(d.get("headers") or {}), files=files, xml=d.get("xml", ""))


def norm(text, *remove):
    """TEXT without the values we sent, times and random ids, so two answers can be compared."""
    from html import escape
    from urllib.parse import quote, quote_plus
    for v in remove:
        for form in {v, escape(v), escape(v, quote=False), quote(v), quote_plus(v),
                     quote(v, safe=""), json.dumps(v)[1:-1]}:
            if form:
                text = text.replace(form, "")
    text = re.sub(r"\b(?=[A-Za-z]*\d)(?=\d*[A-Za-z])[A-Za-z0-9]{24,}\b", "", text)  # one-time form values
    text = re.sub(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d[\d:.Z+]*", "", text)
    text = re.sub(r"\d\d:\d\d:\d\d|\b\d{1,2}:\d\d ?[AP]M\b", "", text)
    return re.sub(r"\b[0-9a-f]{16,}\b|eyJ[\w.-]+", "", text)


__all__ = ["COLLECTOR", "JWT", "LOGIN", "REGISTER", "WHO", "Account", "Scan", "clone", "guess",
           "norm", "set_cookies"]
