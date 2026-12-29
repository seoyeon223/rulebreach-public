"""What a visitor sends without typing it: headers, cookies, the address itself, hidden switches, reset links."""

import base64
import hashlib
import random
import re
import secrets

from .access import hide
from .access import objects as objects_of
from .client import Req, Session
from .engine import WHO, norm, set_cookies
from .injection import SQL_ERRORS, cut, shown, steady
from .interpret import objects, waiting

SAME = 8  # places at which one header or cookie is shown to run a script
HEADERS = ("User-Agent", "Referer", "X-Forwarded-For")
ROLE = re.compile(r"admin|role|privilege|is_?staff|super_?user|authenticated|authori[sz]ed|premium|is_?paid|user_?type",
                  re.IGNORECASE)
SESSION = re.compile(r"sess|sid|token|auth$|jwt|csrf|xsrf", re.IGNORECASE)
FORGOT = re.compile(r"forg|recover|lost|reset", re.IGNORECASE)
FLIP = {"0": "1", "false": "true", "no": "yes", "n": "y", "user": "admin", "guest": "admin", "member": "admin",
        "normal": "admin", "": "1"}


def flipped(value):
    new = FLIP.get(str(value).lower())
    return new and (new.title() if str(value)[:1].isupper() else new)


def jar(scan, r):
    """The cookies R travels with: the account's own, and those its answer sets."""
    given = Session()
    set_cookies(given, scan.baseline(r))
    return (scan.me() or Session("cookie")).but({}, given.cookies)


def with_cookie(s, name, value):
    return s.but({name: value})


def carriers(scan, r):
    """(label, how to send a value there, how to write it down)"""
    s = jar(scan, r)
    for h in HEADERS:
        yield f"header:{h}", lambda v, h=h: r.send(scan.client, scan.me(), headers={h: v}), h
    for name in s.cookies:
        if not SESSION.search(name):
            yield f"cookie:{name}", lambda v, n=name: r.send(scan.client, with_cookie(s, n, v)), f"Cookie: {name}"


def headers_and_cookies(scan, r):
    if scan.baseline(r).status not in range(200, 400):
        return
    clean = r.send(scan.client, scan.me()).text
    for label, send, line in carriers(scan, r):
        where = f"{r.key} [{label}]"
        write = lambda v, line=line: r.show(session=scan.me()) + (
            f"\n{line}={v}" if line.startswith("Cookie") else f"\n{line}: {v}")
        scan.mark("sqli-error", where)
        a = send("rp'")
        m = SQL_ERRORS.search(a.text)
        if m and not SQL_ERRORS.search(clean) and not SQL_ERRORS.search(send("rp''").text):
            scan.found("sqli-error", where, f"이 값에 따옴표를 하나 넣으면 데이터베이스 오류 \"{m.group(0)[:80]}\"가 나오고, "
                       "두 개 넣으면 나오지 않았습니다.", write("rp'"), cut(a.text, m.group(0)))
        echo(scan, r, where, label, send, write)


def echo(scan, r, where, label, send, write):
    """Markup in a header matters when others see it (a log page), or when a link can put it there."""
    t = "rpx" + secrets.token_hex(4)
    a = send(f"<{t}>")
    if "html" not in (a.kind or "text/html") or f"<{t}>" not in a.text:
        return
    # a banner or a log that every page prints is one flaw: some places prove it, the rest cost browser time
    if sum(c.startswith("xss-") and w.endswith(f"[{label}]") for c, w in list(scan.findings)) >= SAME:
        return
    n = "rpx" + str(random.randint(10**7, 10**8))
    value = f"<img src=x onerror=alert('{n}')>"
    send(value)
    if r.method != "GET":
        return
    scan.mark("xss-stored", where)
    path = r.build()[1]
    ran, shot = scan.browser.script_runs(path, n, scan.me())  # an ordinary visit, without our header
    if ran:
        scan.found("xss-stored", where, "이 값에 넣은 스크립트가 저장되어, 평소처럼 화면을 연 브라우저에서 실행됐습니다.",
                   write(value), shot=shot)
        return
    if not label.startswith("header"):
        return
    scan.mark("xss-reflected", where)
    s = scan.me()
    carrying = Session("header", {**(s.headers if s else {}), label.split(":")[1]: value}, dict(s.cookies) if s else {},
                       in_pages=True)
    ran, shot = scan.browser.script_runs(path, n, carrying)
    if ran:
        scan.found("xss-reflected", where, "이 헤더에 넣은 스크립트가 화면에서 실행됐습니다. 다른 사람의 브라우저가 이 헤더를 보내게 "
                   "하기는 어려워 심각도를 낮게 매겼습니다.", write(value), severity="low", shot=shot)


BREAKS = ("<img src=x onerror=alert({n})>", "'+alert({n})+'", '"+alert({n})+"', "</script><script>alert({n})</script>")


SCRIPT = re.compile(r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
JS = re.compile(r"""'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`|//[^\n]*|/\*.*?\*/"""
                r"""|(?<=[(,=:\[!&|?{};+\n])[ \t]*/(?![*/])(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/""", re.DOTALL)


def as_code(html, call):
    """Is CALL, sent as a value, a part of a program in this page rather than of a text in it?"""
    return any(call in JS.sub(" ", body) for body in SCRIPT.findall(html))


def visits(scan):
    """Statistics and logs show what the header of an earlier visit said, on another page than the one visited."""
    reqs = scan.safe()
    places = [r for r in reqs if r.method == "GET" and scan.baseline(r).status in range(200, 400)][:80]
    shown_on = [r for r in places if scan.baseline(r).ok and "html" in scan.baseline(r).kind]
    if not shown_on:
        return
    sent, found = {}, {}

    def dress(header, value):  # programs keep only a Referer that looks like an address
        return f"http://{value}.example/" if header == "Referer" else value

    def visit(scan, r):
        for h in HEADERS:
            t = "rpx" + secrets.token_hex(4)
            sent[t] = (r, h)
            r.send(scan.client, None, headers={h: dress(h, t)})  # a visitor

    def look(scan, page):
        a = page.send(scan.client, scan.me())
        for t in set(re.findall(r"rpx[0-9a-f]{8}", a.text)) & set(sent):
            r, h = sent[t]
            if r.key != page.key:  # the page itself is looked at above
                found.setdefault((h, r.key), (h, r, []))[2].append(page)

    scan.pool(visit, places)
    scan.pool(look, shown_on)
    told = set()

    def try_it(scan, h, r, pages):
        where = f"{r.key} [header:{h}]"
        scan.mark("xss-stored", where)
        for shape in BREAKS:
            for page in pages[:3]:
                if (h, page.key) in told:  # one log of all visits is one flaw
                    return
                n, path = str(random.randint(10**7, 10**8)), page.build()[1]
                value = dress(h, shape.format(n=n))
                for i in range(4):  # some show only the sites that sent the most visits, or that link from several pages
                    r.send(scan.client, None, headers={h: value + (str(i) if h == "Referer" else "")})
                ran, shot = scan.browser.script_runs(path, n, scan.me())
                # a library from elsewhere may be missing here, and the program that holds our value then never starts
                held = not ran and as_code(page.send(scan.client, scan.me()).text, f"alert({n})")
                if ran or held:
                    told.add((h, page.key))
                    scan.found("xss-stored", where, f"로그인하지 않은 방문자가 이 헤더에 넣은 스크립트가 저장되어, `{path}` 화면"
                               + ("을 연 브라우저에서 실행됐습니다." if ran else "의 스크립트 안에서 글자가 아니라 코드가 됐습니다. 시험 환경에서는 "
                                  "그 스크립트가 부르는 외부 라이브러리를 받을 수 없어 실행까지는 보지 못했습니다."), f"{r.show()}\n{h}: {value}\n\nGET {path}", shot=shot)
                    return

    scan.each_page(try_it, list(found.values())[:SAME])


def address(scan, r):
    """Pages that print their own address."""
    if r.method != "GET" or scan.baseline(r).status not in range(200, 300) or "html" not in scan.baseline(r).kind:
        return
    where, (_, path, _, _) = f"{r.key} [주소]", r.build()
    head, _, query = path.partition("?")
    scan.mark("xss-reflected", where)
    for make in (lambda x: f"{head}/{x}" + (f"?{query}" if query else ""), lambda x: f"{head}?{query}&{x}"):
        if "<rpx>" not in scan.client.send("GET", make("%22%3Crpx%3E"), scan.me()).text:
            continue
        t = "rpx" + str(random.randint(10**7, 10**8))
        url = make(f"%22%3E%3Cimg%20src=x%20onerror=alert('{t}')%3E")
        ran, shot = scan.browser.script_runs(url, t, scan.me())
        if ran:
            scan.found("xss-reflected", where, "주소에 붙인 스크립트가 화면에 그대로 나와 브라우저에서 실행됐습니다.",
                       f"GET {url}", shot=shot)
            return


def switch(scan, check, where, send, old, show):
    """Turn OLD into its opposite. It counts if only that value changes the page, every time."""
    new = flipped(old)
    if not new:
        return
    scan.mark(check, where)

    def look(v):
        a = send(v)
        return (a.status, norm(a.text, str(v), str(old))), a

    first, _ = look(old)
    opened, a = look(new)
    if opened == first or a.status not in range(200, 300) or SQL_ERRORS.search(a.text) or first[0] == 0:
        return
    if any(look(x)[0] != first for x in (old, "rpzz", old)) or look(new)[0] != opened:
        return
    if not steady(lambda x: look(x)[0], [(old, first), (new, opened)]):
        return
    scan.found(check, where, f"`{old}`를 `{new}`로 바꾸자 다른 화면이 나왔습니다. 아무 뜻 없는 값으로는 원래 화면 그대로였고, "
               "되풀이해도 같았습니다.", show(new), shown(a))


def switches(scan, r):
    if scan.baseline(r).status == 0 or r.writes:
        return
    for p in r.points():
        if p[0] == "query" and ROLE.search(p[1]):
            switch(scan, "hidden-flag", scan.where(r, p), lambda v, p=p: r.send(scan.client, scan.me(), p, v),
                   r.value(p), lambda v, p=p: r.show(p, v, session=scan.me()))
    s = jar(scan, r)
    for name, value in s.cookies.items():
        if ROLE.search(name):
            switch(scan, "cookie-trust", f"{r.key} [cookie:{name}]",
                   lambda v, n=name: r.send(scan.client, with_cookie(s, n, v)), value,
                   lambda v, n=name: r.show(session=scan.me()) + f"\nCookie: {n}={v}")


ROLE_COOKIES = {"admin": "1", "is_admin": "1", "isAdmin": "true", "role": "admin", "user_role": "admin", "isadmin": "1"}


def unnamed_cookies(scan, r):
    """Role cookies the pages never show to an ordinary user, because only some logins set them."""
    if scan.baseline(r).status not in range(200, 400) or "html" not in scan.baseline(r).kind and not scan.baseline(r).json():
        return
    s = jar(scan, r)
    names = {k: v for k, v in ROLE_COOKIES.items() if k not in s.cookies}

    def look(extra):
        a = r.send(scan.client, s.but(extra))
        return (a.status, norm(a.text)), a

    junk = dict.fromkeys(names, "rpzz")
    first = look(junk)[0]
    opened = look(names)[0]
    if opened == first or opened[0] not in range(200, 300) or look(junk)[0] != first or look(names)[0] != opened:
        return
    for name, value in names.items():
        got, a = look({name: value})
        if got != first and look({name: "rpzz"})[0] == first and look({name: value})[0] == got and steady(
                lambda x: look(x)[0], [({name: "rpzz"}, first), ({name: value}, got)]):
            where = f"{r.key} [cookie:{name}]"
            scan.mark("cookie-trust", where)
            scan.found("cookie-trust", where, f"어디에도 나오지 않는 쿠키 `{name}={value}`를 붙이자 다른 화면이 나왔습니다. 아무 뜻 없는 "
                       "값으로는 원래 화면 그대로였고, 되풀이해도 같았습니다.",
                       r.show(session=scan.me()) + f"\nCookie: {name}={value}", shown(a))
            return


def objects_in_cookies(scan, r):
    """A cookie a page sets may hold a whole object, which the server builds again on the next visit."""
    me = scan.me()
    s = jar(scan, r)
    for name, value in s.cookies.items():
        if me and me.cookies.get(name) == value or len(value) < 12:
            continue
        where = f"{r.key} [cookie:{name}]"
        scan.mark("deserialization", where)
        for i, (kind, _) in enumerate(objects("")):
            cookie = lambda u, i=i: base64.b64encode(objects(u)[i][1]).decode()
            url = waiting(scan, "deserialization", where, f"{kind} 형식으로 만든 값을 쿠키에 넣자 서버가 그 안의 함수를 실행해 "
                          "수신 서버로 요청을 보냈습니다.",
                          lambda u, n=name, c=cookie: r.show(session=me) + f"\nCookie: {n}={c(u)}")
            r.send(scan.client, with_cookie(s, name, cookie(url)))


def session_in_address(scan):
    """The session id must not be part of an address: addresses end up in logs and in other sites."""
    me = scan.me()
    if me is None or not me.cookies:
        scan.skip("session-in-url", "쿠키로 로그인하지 않음")
        return
    ids = {k: v for k, v in me.cookies.items() if len(v) > 15 and SESSION.search(k)}
    for r in scan.safe():
        if r.method != "GET" or not ids:
            continue
        a = scan.baseline(r)
        scan.mark("session-in-url", scan.where(r))
        named = next((k for k, v in r.query.items() if k in ids and len(str(v)) > 15), None)
        if named:  # its value may be from an earlier login
            scan.found("session-in-url", scan.where(r), f"로그인 쿠키 `{named}`의 값이 주소에 들어 있습니다.",
                       f"GET {r.path}?{named}=(가림)")
            continue
        links = [a.header("location"), *re.findall(r"""(?:href|src|action)=["']([^"']+)""", a.text)]
        for name, v in ids.items():
            hit = next((x for x in links if v in x), None)
            if hit:
                scan.found("session-in-url", scan.where(r), f"로그인 쿠키 `{name}`의 값이 주소에 들어 있습니다.",
                           r.show(session=me), hit.replace(v, "(가림)")[:300])


def forgotten(scan, r):
    """Does the "forgotten password" form say who has an account?"""
    field = next((k for k in r.body or {} if WHO.search(k) or "mail" in k.lower()), None)
    names = [x for x in scan.own(field or "") if ("@" in x) == ("mail" in (field or "").lower())]
    if not r.writes or not field or not FORGOT.search(r.path) or not names:
        return
    where, real = scan.where(r), names[0]
    nobody = "rpnobody" + secrets.token_hex(3) + ("@" + real.split("@")[1] if "@" in real else "")

    def ask(who):
        a = r.send(scan.client, body={field: who})
        return (a.status, a.header("location"), norm(a.text, who)), a

    yes, no = ask(real), ask(nobody)
    if 0 in (yes[1].status, no[1].status):
        return
    scan.mark("user-enum", where)
    if yes[0] != no[0] and ask(nobody.replace("body", "one"))[0] == no[0] and ask(real)[0] == yes[0]:
        scan.found("user-enum", where, "비밀번호 찾기 화면이 있는 계정과 없는 계정에 다르게 대답합니다.",
                   r.show(body={field: nobody}), f"없는 계정: {shown(no[1])}")


def reset_token(scan):
    """A reset link whose secret is only a hash or an encoding of the account's name."""
    names = scan.own()
    if not any(FORGOT.search(r.path) for r in scan.surface.reqs.values()):
        scan.skip("reset-token", "비밀번호를 다시 정하는 기능을 찾지 못함")
        return
    secrets_of = [("MD5", lambda x: hashlib.md5(x.encode()).hexdigest()), ("SHA-1", lambda x: hashlib.sha1(x.encode()).hexdigest()),
                  ("SHA-256", lambda x: hashlib.sha256(x.encode()).hexdigest()),
                  ("Base64", lambda x: base64.b64encode(x.encode()).decode())]
    paths = set()
    for r in list(scan.surface.reqs.values()):
        if FORGOT.search(r.path) and not r.path_params:
            paths |= {r.path, re.sub(r"forgot(ten)?|recover|lost", "reset", r.path, flags=re.IGNORECASE)}
    for path in sorted(paths):
        if scan.client.send("GET", path, None).status in (0, 404, 405):
            continue
        for field in ("login", "email", "username", "user"):
            for key in ("token", "key", "code", "hash"):
                if try_reset(scan, path, field, key, names[:4], secrets_of):
                    return


TOLD = re.compile(r"(reset|temp|recover|verif|activat|confirm)\w*?_?(token|code|key|link|url|hash)|^(token|otp|reset)$", re.IGNORECASE)


def told_token(scan, r):
    """The answer to "I forgot my password" holds what should only have been in the mail."""
    if not r.writes or r.path_params or not FORGOT.search(r.path) or re.search(r"(reset|change|update)[-_]?passw", r.path, re.IGNORECASE):
        return
    names = scan.own()
    mail = next((n for n in names if "@" in n), None)
    who = mail or next(iter(names), None)
    if not who:
        return
    where = scan.where(r)
    scan.mark("reset-token", where)
    named = {k: who for k in (r.body or {}) if WHO.match(k) or "mail" in k.lower()}
    fields = ("email", "username") if mail else ("username", "login")
    for body in ([named] if named else [{f: who} for f in fields] + [{"user": {f: who}} for f in fields]):
        q = Req(r.method, r.path, {}, dict(r.query), {**(r.body or {}), **body}, r.kind or "json", headers=dict(r.headers),
                page=r.page, renew=r.renew)
        a = q.send(scan.client)
        data = a.json() if a.ok else None
        keys = sorted({str(k) for x in objects_of(data) for k, v in x.items()
                       if TOLD.search(str(k)) and isinstance(v, str) and len(v) > 5})
        if keys:
            scan.found("reset-token", where, "로그인하지 않고 다른 사람의 계정 이름으로 비밀번호 찾기를 요청하자, 메일로만 가야 할 값이 응답에 "
                       "들어 있었습니다: " + ", ".join(f"`{k}`" for k in keys), q.show(), hide(a.text))
            return


def try_reset(scan, path, field, key, names, secrets_of):
    def ask(name, value):
        r = Req("GET", path, query={field: name, key: value})
        a = r.send(scan.client)
        return (a.status, a.header("location"), norm(a.text, name, value)), r, a

    where = f"GET {path} [query:{key}]"
    scan.mark("reset-token", where)
    for name in names:
        junk = ask(name, "0" * 32)[0]
        for what, make in secrets_of:
            got, r, a = ask(name, make(name))
            if got == junk or a.status >= 400 or ask(name, make(name + "x"))[0] != junk or ask(name, make(name))[0] != got:
                continue
            scan.found("reset-token", where, f"비밀번호를 다시 정하는 주소의 비밀값이 계정 이름의 {what} 값일 뿐이라 누구나 만들 수 "
                       "있습니다. 다른 값은 거부됐습니다.", r.show(), shown(a))
            return True
    return False


def run(scan):
    reqs = [r for r in scan.safe() if not r.path_params or r.method == "GET"]
    # a few requests each, so they go before the long ones
    scan.pool(switches, reqs)
    scan.pool(objects_in_cookies, reqs)
    scan.pool(unnamed_cookies, [x for r in reqs for x in (r, *scan.filled(r))])
    scan.each_page(headers_and_cookies, reqs)
    visits(scan)
    pages, seen = [], set()
    for r in reqs:
        if r.method == "GET" and r.path not in seen:
            seen.add(r.path)
            pages.append(r)
    scan.each_page(address, pages[:150])
    scan.pool(forgotten, reqs)
    session_in_address(scan)
    scan.pool(told_token, list(scan.surface.reqs.values()))
    reset_token(scan)
