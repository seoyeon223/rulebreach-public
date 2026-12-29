"""Addresses and value names the host read in the program's code: keep those that the running program knows."""

import re
from collections import defaultdict
from urllib.parse import urlsplit

from .client import Req
from .engine import LOGIN, REGISTER, norm
from .surface import DANGER, LOGOUT, NOISE, STATIC, guess

PER_PART = 60  # one large part of a program must not use up everything


def _request(method, path, body=(), kind="json", query=(), sink=False, values=None):
    known_value = lambda k: (values or {}).get(k, guess(k))
    r = Req(method, path, {}, {k: known_value(k) for k in query}, None, "", "code")
    if method != "GET":
        r.body, r.kind = {k: known_value(k) for k in body}, kind or "json"
    for name in re.findall(r"\{([^}]+)\}", path):
        r.path_params[name] = guess(name)
    r.sink = sink
    return r


def answer(scan, r, who):
    a = r.send(scan.client, who)
    return a.status, norm(a.text, *map(str, r.path_params.values()))[:3000], a


def known(scan, r, who):
    """Does the program know this address? One that cannot exist, next to it, is answered differently then."""
    there = answer(scan, r, who)
    if there[0] in (0, 405, 501):
        return None
    head, _, last = r.path.rstrip("/").rpartition("/")
    slash = "/" if r.path.endswith("/") else ""
    suffix = "." + last.rsplit(".", 1)[1] if re.search(r"\.\w{2,5}$", last) else ""
    if "{" in last:  # the part before it decides
        head, _, before = head.rpartition("/")
        if not before or "{" in before:
            return there[2] if there[0] != 404 else None
        fake = f"{head}/rpnone7391/{last}{slash}"
    else:
        fake = f"{head}/rpnone7391{suffix}{slash}"
    none = answer(scan, Req(r.method, fake, dict(r.path_params), dict(r.query), r.body, r.kind), who)
    same = there[0] == none[0] and (there[1].replace(last, "") == none[1].replace("rpnone7391", "") or there[0] == 404 and
                                    "html" in there[2].kind)
    return None if same else there[2]


def settle(scan, r, who, before=None):
    """Leave out the values whose guess breaks a request that works without them."""
    names = {k: v for k, v in r.query.items() if before is None or k not in before}
    if not names or r.send(scan.client, who).ok:
        return
    r.query = dict(before or {})
    if not r.send(scan.client, who).ok:
        r.query = {**r.query, **names}  # it needs some of them: which ones is not known
        return
    for k, v in list(names.items())[:12]:
        r.query[k] = v
        if not r.send(scan.client, who).ok:
            del r.query[k]


def run(scan, routes, writes=True):
    """Returns the pages among them."""
    surface, who = scan.surface, scan.me()
    scan.hot, scan.from_code = set(), {}
    parts, new, pages = defaultdict(int), [], []
    for x in routes:
        r = _request(*x)
        if DANGER.search(r.path) or LOGOUT.search(r.path) or NOISE.search(r.path) or STATIC.search(r.path) or (
                r.method != "GET" and not writes) or not scan.client.allowed(r.path):
            continue
        part = "/".join(r.path.split("/")[:4])
        parts[part] += 1
        if parts[part] <= PER_PART:
            new.append(r)

    def one(scan, r):
        old = surface.reqs.get(r.key)
        if old is not None:
            if r.sink:
                scan.hot.add(r.key)
            scan.from_code[r.key] = old
            before, more = dict(old.query), {k: v for k, v in r.query.items() if k not in old.query}
            if more and not old.gql:
                old.query = {**old.query, **more}
                settle(scan, old, who, before)
            if r.body and old.body is not None and old.source != "request":
                old.body = {**r.body, **old.body}
            return
        a = known(scan, r, who)
        if a is None:
            return
        settle(scan, r, who)
        r.query = {k: v for k, v in r.query.items() if not re.fullmatch(r"(?i)debug|page|limit|offset", k)} if len(r.query) > 14 else r.query
        surface.add(r)
        if r.key in surface.reqs:
            scan.from_code[r.key] = surface.reqs[r.key]
            if r.sink:
                scan.hot.add(r.key)
            if r.method == "GET" and "html" in a.kind and a.ok and not r.path_params:
                pages.append(r.path)

    scan.pool(one, new)
    if scan.from_code:
        surface.notes.append(f"프로그램의 코드에서 읽은 주소 {len(routes)}개 가운데 실제로 답하는 {len(scan.from_code)}개를 씀")
    return sorted(pages)


OPEN = re.compile(r"health|ping|version|public|share|static|webhook|oauth|openid|saml|sso|lang|locale|i18n|translation|manifest|captcha|"
                  r"setup|install|bootstrap|register|sign-?up|login|log-in|sign-?in|session|csrf|token|password|forgot|verif|invit|"
                  r"robots|sitemap|feed|rss|docs?|swagger|openapi|metrics|logo|avatar|image|thumb|theme|brand|callback|graphql|"
                  r"^/$|(^|/)(config|settings|options|info|init|app|me|user|plugins?|features?|auth\w*)(/|$)", re.IGNORECASE)


def unguarded(scan):
    """Nearly every address in the code asks for a login, and a few that do work do not: forgotten ones."""
    from .access import empty, refusal

    if not scan.accounts or not getattr(scan, "from_code", None):
        return
    closed, opened = [], []
    me = scan.me()

    def look(scan, r):
        a = r.send(scan.client)
        if a.status == 0:
            return
        no = a.status in (401, 403) or a.status in range(300, 400) and LOGIN.search(urlsplit(a.header("location")).path) or refusal(a.json())
        if no:
            closed.append(r)
        elif a.ok and isinstance(a.json(), (dict, list)) and not OPEN.search(r.path) and not LOGIN.search(r.path) and not REGISTER.search(r.path):
            b = r.send(scan.client, me)
            if b.ok and b.json() is not None and not empty(a.json()):
                opened.append((r, a))

    reqs = list(scan.from_code.values())
    scan.pool(look, reqs)
    scan.log(f"로그인을 요구하는 주소 {len(closed)}개, 요구하지 않는 주소 {len(opened)}개")
    if len(closed) < 5 or len(opened) > len(closed) * 0.6:
        return  # much of it is meant for everybody
    parts = defaultdict(list)
    for r, a in opened:
        parts[re.sub(r"/[^/]*$", "", r.path) or "/"].append((r, a))
    # lists that anybody may read are common and mostly meant; something that is asked to act is not
    parts = {part: found for part, found in parts.items() if any(r.writes for r, _ in found)}
    for part, found in sorted(parts.items())[:5]:
        r, a = min((x for x in found if x[0].writes), key=lambda x: x[0].path)
        where = scan.where(r)
        scan.mark("access-bypass", where)
        scan.found("access-bypass", where, f"프로그램의 다른 기능 {len(closed)}개는 로그인을 요구하는데 `{part}` 아래의 기능은 로그인하지 않아도 "
                   "답합니다: " + ", ".join(f"`{x.key}`" for x, _ in found[:6]) + ". 일부러 열어 둔 기능인지 확인해야 합니다.",
                   r.show(), a.text[:600], "medium", title="로그인 확인이 빠진 기능")


