"""What takes more than one request to reach: pages that open only after other pages, and logins of single parts.

A step is attacked like any other request, but before every single attack the steps in front of it are taken again, in
a visit of its own. Otherwise the program answers "please start over", and nothing we send arrives.

Programs whose pages send everything with scripts show no forms to follow. There the browser goes from the first page to
the last one like a customer, and what it sent is repeated: one-time values are read again from the answers in front.
"""

import re
import secrets
import threading
import time
from dataclasses import dataclass, fields, replace
from html import unescape
from urllib.parse import parse_qsl, urljoin, urlsplit

from .client import Req, Response, Session
from .engine import LOGIN, REGISTER, WHO, norm, set_cookies
from .surface import (
    AHEAD,
    DANGER,
    FILLED,
    LOGOUT,
    ONE_TIME,
    Page,
    Surface,
    changes_password,
    from_browser_request,
    guess,
    read_page,
    wipes,
)

DEPTH, WIDTH, MOST = 6, 8, 40  # steps in a row, ways on from one page, steps to attack
NEXT = re.compile(r"next|continu|proceed|step|start|begin|confirm|다음|계속|시작|확인|下一步", re.IGNORECASE)
STAGE = re.compile(r"^(step|stage|phase|part|wizard|state|screen|s)$", re.IGNORECASE)
COMMON = (("admin", "admin"), ("admin", "password"), ("admin", "123456"), ("admin", "1234"), ("admin", "admin123"),
          ("test", "test"), ("root", "root"), ("user", "user"), ("guest", "guest"))


def follow(client, session, path, answer):
    """The page we end up on after ANSWER to PATH. Keeps the cookies in SESSION. (path, answer)"""
    set_cookies(session, answer)
    for _ in range(3):
        to = urljoin(client.base + path, answer.header("location"))
        if answer.status not in range(300, 400) or not to.startswith(client.base + "/") or LOGOUT.search(to):
            break
        path = to[len(client.base):].split("#")[0]
        answer = client.send("GET", path, session)
        set_cookies(session, answer)
    return path, answer


def came(client, path):
    return {"Referer": client.base + path} if path else {}


def hidden(text, r):
    """The values that the page with the form of R holds now and that a person does not type."""
    if r.source == "request":  # the browser sent it so: a script may have changed them on purpose
        return {}
    names = set(r.body if r.writes else r.query)
    for f in Page(text).forms:
        if names and set(f["fields"]) == names:
            return {k: v for k, (v, kind) in f["fields"].items() if kind == "hidden" and v}
    return {}


@dataclass
class Step(Req):
    before: tuple = ()  # what comes first, in this order
    account: object = None  # whose visit it is; None: a visitor's
    after: tuple = ()  # what follows: a value sent now may do its harm there

    @property
    def key(self):
        return f"{self.method} {self.path}{self.mark} ({len(self.before) + 1}번째 단계)"

    @property
    def mark(self):
        stage = next((f"{k}={v}" for k, v in self.query.items() if STAGE.match(k)), "")
        return f"?{stage}" if stage else ""

    def walk(self, client):
        """A new visit, up to the page in front of this step: (session, text of that page)"""
        s = (self.account.enter(client)[0] if self.account else None) or Session()
        s.again = None  # signing in once more would start from the beginning
        last, texts = go(client, s, self.before, "", [])
        self.came_from = last
        self.seen.texts = texts
        return s, texts[-1] if texts else ""

    def ready(self, client, session=None):
        return self.walk(client)[0]

    def send(self, client, session=None, point=None, value=None, body=None, raw=False, headers=None, timeout=12):
        s, text = self.walk(client)
        if self.writes:
            fresh = {**hidden(text, self), **grabbed(self, self.seen.texts)}
            if point:
                fresh.pop(point[1], None)
            body = {**fresh, **(body or {})}
        method, path, h, data = self.build(point, value, body, raw)
        a = client.send(method, path, s, {**h, **came(client, self.came_from), **(headers or {})}, data, timeout, self.key)
        if a.status in range(300, 400):
            path, a = follow(client, s, path, a)
        else:
            set_cookies(s, a)
        self.seen.session, self.seen.later = s, []
        if self.after and a.status:  # what the next pages say belongs to the answer
            began = time.time()
            here = path if self.method == "GET" else self.came_from
            _, texts = go(client, s, self.after, here, [*self.seen.texts, a.text], self.seen.later)
            later = texts[len(self.seen.texts) + 1:]
            a = Response(a.status, a.headers, "\n".join([a.text, *later]).encode(), a.seconds + time.time() - began)
        return a

    def __post_init__(self):
        self.seen = threading.local()  # of the last send of this thread: answers, session and pages

    def points(self):
        out = super().points()
        return [p for p in out if p[1] not in self.grabs][:12] if self.after else out

    def show(self, point=None, value=None, body=None, session=None):
        first = [" ".join(r.build()[:2]) + (f"  ({', '.join(r.body)})" if r.body else "") for r in self.before]
        then = [" ".join(r.build()[:2]) for r in self.after]
        return "먼저 차례로 보낼 요청:\n" + "\n".join(f"  {x}" for x in first) + "\n\n" + super().show(
            point, value, body, session if self.account else None) + (
                "\n\n이어서 보낼 요청:\n" + "\n".join(f"  {x}" for x in then) if then else "")


def go(client, s, reqs, last, texts, pages=None):
    """Send REQS one after another. TEXTS are the answers so far. (address we are at, all answers)"""
    texts = list(texts)
    for n, r in enumerate(reqs):
        fresh = {**hidden(texts[-1] if texts else "", r), **grabbed(r, texts)} if r.writes else None
        method, path, h, data = r.build(body=fresh)
        at, a = follow(client, s, path, client.send(method, path, s, {**h, **came(client, last)}, data))
        texts.append(a.text)
        if r.method == "GET" or at != path:  # an address a script calls is not where the visitor is
            last = at
            if pages is not None:
                pages.append((at, a.text, n))
    return last, texts


def grabbed(r, texts):
    """The one-time values of R, read from the newest answer that has them."""
    out = {}
    for k, left in r.grabs.items():
        for text in reversed(texts):
            if m := re.search(re.escape(left) + r"""([^"'<>&\s\\]{8,})""", text):
                out[k] = m.group(1)
                break
    return out


def same_way(r):
    """Two steps with this in common are one step."""
    return (r.method, r.path, tuple(sorted(r.body or {})), tuple(sorted(
        (k, v if STAGE.match(k) or not str(v).isdigit() else "0") for k, v in r.query.items())))


def ways_on(client, path, text):
    """The forms of a page, and its links that look like a next step."""
    there = Surface()
    read_page(there, client.base, path.split("?")[0], text)
    out = [r for r in there.reqs.values() if r.body is not None]
    for f in Page(text).forms:  # a form that sends its values in the address
        url = urljoin(client.base + path, f["action"] or path)
        if f["method"] == "GET" and url.startswith(client.base + "/") and len(f["fields"]) > 0:
            u = urlsplit(url)
            out.append(Req("GET", u.path or "/", query={**dict(parse_qsl(u.query)), **{
                k: v for k, (v, _) in f["fields"].items()}}, source="page", page=path))
    here = path.split("?")[0]
    for href, label in re.findall(r"""<a\b[^>]*?href\s*=\s*["']?([^"'\s>]+)[^>]*>(.*?)</a>""", text, re.IGNORECASE | re.DOTALL):
        url = urljoin(client.base + path, unescape(href))
        u = urlsplit(url)
        q = dict(parse_qsl(u.query))
        staged = any(STAGE.match(k) for k in q)
        said = re.sub(r"<[^>]+>|\s+", " ", label).strip()
        if url.startswith(client.base + "/") and (staged or u.path == here and q or NEXT.search(said) and len(said) < 40):
            out.append(Req("GET", u.path or "/", query=q, source="page", page=path))
    seen, ways = set(), []
    for r in out:
        address = r.build()[1]
        if same_way(r) in seen or DANGER.search(address) or LOGOUT.search(address) or changes_password(r) or wipes(r) or r.files:
            continue
        seen.add(same_way(r))
        ways.append(r)
    ways.sort(key=lambda r: (not r.writes, not any(STAGE.match(k) for k in r.query)))
    return ways[:WIDTH]


def fill(r):
    """What a careful person would type: something in every box."""
    q = {k: v if v != "" else guess(k) for k, v in r.query.items()}
    b = None if r.body is None else {k: v if v != "" else guess(k) for k, v in r.body.items()}
    return replace(r, query=q, body=b, renew=())


def needs_visit(client, step):
    """Does the same request say something else to someone who did not come this way?"""
    def shape(a):
        return a.status, norm(a.text, *[str(v) for v in [*step.query.values(), *(step.body or {}).values()] if len(str(v)) > 3])

    # a program that only looks at where we came from is no reason to walk, but a browser would say it
    alone = replace(step, before=())
    there = [step.send(client) for _ in range(2)]
    here = [alone.send(client) for _ in range(2)]
    if not there[0].ok or 0 in (there[1].status, here[0].status, here[1].status):
        return False
    a, b, c, d = map(shape, (*there, *here))
    return a == b != c == d


def find(scan):
    """Follow the forms and next links of every page, each time in a new visit."""
    client, surface = scan.client, scan.surface
    end = time.time() + min(60, scan.job["seconds"] * 0.1)
    user = next(iter(scan.users()), None)
    # one page of every kind, and those that offer a next step before the rest
    shapes = {}
    for path in surface.pages:
        if "#" not in path:
            shapes.setdefault(re.sub(r"\d+", "0", path), path)
    done, steps = set(), {}

    def trail(scan, path, account):
        queue = [((Req("GET", *split(path)),), 1)]
        while queue and time.time() < end and len(steps) < MOST:
            before, depth = queue.pop(0)
            text = Step("GET", "/", before=before, account=account).walk(client)[1]
            if depth == 1 and account is None and user and "password" in text.lower():
                return  # the login page, most likely: the visit of a user follows
            at = before[-1].build()[1] if before[-1].method == "GET" else before[-1].path
            for r in map(fill, ways_on(client, at, text)):
                with scan.lock:
                    if (same_way(r), account is None) in done:
                        continue
                    done.add((same_way(r), account is None))
                step = Step(r.method, r.path, r.path_params, r.query, r.body, r.kind, "page", r.page, before=before,
                            account=account)
                if r.method == "GET" and not any(STAGE.match(k) for k in r.query) \
                        and any(b.method == "GET" and b.path == r.path for b in before[1:]):
                    continue  # round and round on one page
                if depth > 1 and needs_visit(client, step):
                    with scan.lock:
                        steps[step.key, account is None] = step
                if depth < DEPTH and not (r.method == "GET" and r.path == before[0].path and not r.query):
                    queue.append(((*before, r), depth + 1))

    paths = list(shapes.values())[:120]
    scan.pool(trail, [(p, None) for p in paths], 6)
    if user:
        scan.pool(trail, [(p, user) for p in paths], 6)
    if "write" not in scan.deny:
        for step in recorded(scan, user):
            if wipes(step):
                continue
            steps[step.key, False] = step
            alone = surface.reqs.get(f"{step.method} {step.path}")
            if alone and not alone.send(client, scan.me()).ok:
                del surface.reqs[alone.key]  # of no use without what comes first
    for step in steps.values():
        surface.steps.setdefault(step.key, step)
    if steps:
        surface.notes.append(f"앞 단계를 거쳐야만 열리는 요청 {len(steps)}개를 찾음. 공격할 때마다 앞 단계를 다시 밟음")
    return len(steps)


def recorded(scan, user, most=3):
    """Let the browser go on to the end from the pages that look like a beginning. The requests that took a visit to
    reach, each with what came before and after."""
    client, surface = scan.client, scan.surface
    begins, lock = [], threading.Lock()

    def look(scan, path):
        text = re.sub(r"(?s)<(script|style).*?</\1>|<[^>]+>|\s+", " ", client.send("GET", path, scan.me()).text)
        place = next((i for i in (3, 0, 1) if AHEAD[i].search(text)), None)
        if place is not None:
            with lock:
                begins.append(((3, 0, 1).index(place), len(begins), path))

    shapes = {}
    for path in surface.pages:
        if not LOGIN.search(path):
            shapes.setdefault(re.sub(r"\d+", "0", path).split("?")[0] + scan.surface.route(path), path)
    scan.pool(look, [(p,) for p in list(shapes.values())[:60]], 8)
    logs = []

    def drive(scan, path, who):
        s = who.enter(client)[0] if who else None
        log = scan.browser.travel(path, s, min(30, scan.job["seconds"] * 0.06))
        if who is user:
            with lock:
                logs.append((sum(x[0] != "GET" for x in log), path, log))

    first = [p for _, _, p in sorted(begins)[:most]]
    scan.each_page(drive, [(p, user) for p in first], most)
    done, path, _ = max(logs, key=lambda x: x[0], default=(0, "", None))
    if done > 1:  # the second account gets records of its own, to compare with those of the first
        scan.each_page(drive, [(path, x) for x in scan.users()[1:2]], 1)
    out = {}
    for _, _, log in logs:
        hops = hops_of(client, log)
        for i, r in enumerate(hops):
            if i < 2 or not r.writes or not set(r.body or {}) - set(r.grabs) or not any(h.writes for h in hops[:i]):
                continue
            step = Step(**{f.name: getattr(r, f.name) for f in fields(Req)}, before=tuple(hops[:i]), account=user,
                        after=tuple(hops[i + 1:i + 6]))
            if (step.method, step.path) not in out:
                out[step.method, step.path] = step
    return list(out.values())


def hops_of(client, log):
    """What the browser sent, as requests that can be sent again."""
    hops, texts = [], []
    for method, address, ctype, headers, body, text in log:
        one = Surface()
        from_browser_request(one, client.base, method, client.base + address, body, ctype, headers)
        r = next(iter(one.reqs.values()), None)
        if r is not None:
            r.renew = ()
            for k, v in (r.body or {}).items():
                if isinstance(v, str) and len(v) > 7 and v != guess(k) and FILLED not in v:
                    for old in reversed(texts):
                        at = old.find(v)
                        if at > 0 and re.search(r"[\w\"'=:]{4}", old[max(0, at - 30):at]):
                            r.grabs[k] = old[max(0, at - 30):at]
                            break
            hops.append(r)
        texts.append(text)
    return hops


def shown_later(scan, r, p):
    """A script sent in one step may run on the page of a later one."""
    t = "rpx" + str(secrets.randbelow(9 * 10**8) + 10**8)
    value = f"<img src=x onerror=alert('{t}')>"
    where = scan.where(r, p)
    scan.mark("xss-stored", where)
    r.send(scan.client, scan.me(), p, value)
    path, n = next(((at, n) for at, text, n in r.seen.later if value in text), ("", 0))
    if not path:
        return
    until = replace(r, after=r.after[:n + 1])  # stop there: the last step may empty the page again
    until.send(scan.client, scan.me(), p, value)
    ran, shot = scan.browser.script_runs(path, t, until.seen.session, referer=until.came_from)
    if ran:
        scan.found("xss-stored", where, f"이 단계에서 넣은 스크립트가 이어지는 `{path}` 화면에서 실행됐습니다.",
                   r.show(p, value, session=scan.me()), shot=shot)


def split(path):
    u = urlsplit(path)
    return u.path or "/", {}, dict(parse_qsl(u.query, keep_blank_values=True))


BUTTON = re.compile(r"submit|button|btn", re.IGNORECASE)


def doors(scan):
    """Login forms other than the one we use."""
    mine = {a.login.path for a in scan.accounts if a.login}
    out = {}
    boxes = {frozenset(a.login.body or {}) for a in scan.accounts if a.login}
    for r in list(scan.surface.reqs.values()):
        sent = r.body if r.method == "POST" and r.kind == "form" else r.query if r.method == "GET" else {}
        pw = [k for k in sent or {} if re.search(r"pass|pwd", k, re.IGNORECASE) and not BUTTON.search(k)]
        who = [k for k in sent or {} if k not in pw and not BUTTON.search(k) and (WHO.match(k) or re.search(r"user|login|mail", k, re.IGNORECASE))]
        if len(pw) == 1 and len(who) == 1 and len(sent) < 6 \
                and not re.search(r"regist|sign-?up|add|creat|edit|chang|reset", r.path, re.IGNORECASE):
            out[r.key] = (r, who[0], pw[0], r.path in mine or frozenset(sent) in boxes)
    return list(out.values())


def typed(r, values):
    """R with VALUES in its boxes."""
    if r.method == "GET":
        return replace(r, query={**r.query, **values}, renew=())
    return replace(r, body={**r.body, **values}, renew=())


def enter_parts(scan):
    """Try our own accounts and the most common passwords on every login form. Whatever opens is opened again with every
    login. Returns the addresses behind."""
    client, opened, end = scan.client, [], time.time() + scan.job["seconds"] / 15
    user = next(iter(scan.users()), None)
    named = [(w, p) for a in scan.accounts for w, p in [own_words(a)] if w and p]
    taken = {w for w, _ in named}

    def attempt(r, who, pw, name, word, main):
        # a new visit each time: whoever got in once would stay in, whatever comes next
        s = (user.enter(client)[0] if user and not main else None) or Session()
        if r.renew:
            s, fresh = r.renewed(client, s)
        else:
            fresh = {}
        method, path, h, data = typed(r, {**fresh, who: name, pw: word}).build()
        path, a = follow(client, s, path, client.send(method, path, s, h, data))
        form = "password" in a.text.lower() and re.search(r"type\s*=\s*[\"']?password", a.text, re.IGNORECASE)
        return path, norm(a.text, name, word), a, bool(form)

    def door(scan, r, who, pw, main):
        if time.time() > end:
            return
        scan.mark("default-login", r.key)
        wrong = attempt(r, who, pw, "rpnobody77", "rp-wrong-1", main)
        if not wrong[2].status:
            return
        pairs = [x for x in ([] if main else named) + [x for x in COMMON if x[0] not in taken]]
        for name, word in pairs:
            path, text, a, form = attempt(r, who, pw, name, word, main)
            if not a.ok or form or (path.partition("?")[0], a.body) == (wrong[0].partition("?")[0], wrong[2].body) or (path, text) == wrong[:2] or not wrong[3] and path == wrong[0]:
                continue
            # the same name with a wrong password must be refused like anybody else
            refused = attempt(r, who, pw, name, word + "-no", main)
            if (refused[0], refused[1]) == (path, text) or not refused[3] and refused[0] == path:
                continue
            if (name, word) in COMMON and name not in taken:
                scan.found("default-login", r.key, f"`{name}` / `{word}`로 로그인됐습니다. 같은 아이디에 다른 비밀번호를 넣으면 "
                           "거절됩니다.", typed(r, {who: name, pw: word}).show(), f"로그인 뒤 화면: {path}")
            if user and not main:
                step = typed(r, {who: name, pw: word})
                step.renew = r.renew
                with scan.lock:
                    user.also.append(step)
                    user.at = 0
                    opened.append(path)
            return

    scan.pool(lambda s, *x: door(s, *x), doors(scan)[:25], 1)
    return list(dict.fromkeys(opened))


def made(scan, room):
    """Fill in every form that makes something once more, with names of its own: a second "rptest" is often refused, and
    then no page of that kind of record is ever seen. Returns the pages that show what was made."""
    out, end = [], time.time() + room
    forms = [r for r in list(scan.surface.reqs.values()) if r.kind in ("form", "multipart") and r.method == "POST" and r.body
             and not LOGIN.search(r.path) and not REGISTER.search(r.path) and not changes_password(r) and not r.path_params]
    for r in forms[:25]:
        if time.time() > end:
            break
        mine = secrets.token_hex(3)
        body = {k: f"rp{mine}" for k, v in r.body.items() if v == FILLED and k not in r.renew}
        if not body:
            continue
        # what is for one person or not finished yet shows fewer functions
        body.update({k: "0" for k, v in r.body.items() if v in ("1", 1, "") and re.search(r"(?i)private|personal|draft", k)})
        a = r.send(scan.client, scan.me(), body=body)
        to = urljoin(scan.client.base + r.path, a.header("location")) if a.status in (302, 303) else ""
        if to.startswith(scan.client.base + "/") and not DANGER.search(to):
            to = to[len(scan.client.base):].split("#")[0]
            if to not in scan.surface.pages and re.search(r"\d|" + mine, to) and to not in out:
                out.append(to)
    return out


def own_words(account):
    body = (account.login.body if account.login else None) or {}
    pw = next((v for k, v in body.items() if re.search(r"pass|pwd", k, re.IGNORECASE)), "")
    who = next((v for k, v in body.items() if WHO.match(k) or re.search(r"user|login|mail", k, re.IGNORECASE)), "")
    return who, pw


__all__ = ["FILLED", "ONE_TIME", "Step", "enter_parts", "find", "made", "shown_later"]
