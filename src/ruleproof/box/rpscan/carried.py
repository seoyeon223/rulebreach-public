"""Signed tokens that travel outside the login: in an address, a form field or a cookie of their own."""

import functools
import secrets

from .client import Session
from .engine import JWT, clone, norm
from .forge import forgeries, public_keys, weak_key


def carriers(scan):
    """Where a token goes: (request, how to send another one in its place, the token, label)."""
    me = scan.me()
    mine = {t for v in (me.headers.values() if me else ()) for t in JWT.findall(v)}
    pool = {t for vs in scan.surface.values.values() for v in vs for t in JWT.findall(str(v))}
    for r in scan.safe():
        for p in r.points():
            for t in JWT.findall(str(r.value(p))):
                if t not in mine:
                    yield r, lambda c, x, r=r, p=p: r.send(c, me, p, x), t, scan.where(r, p)
        base = scan.baseline(r)
        for raw in base.all("set-cookie"):
            name, _, value = raw.split(";")[0].partition("=")
            for t in JWT.findall(value):
                def by_cookie(c, x, r=r, name=name, value=value, t=t):
                    s = (me or Session()).but({name: value.replace(t, x)})
                    return clone(r, r.body or {}).send(c, s) if r.body else r.send(c, s)
                yield r, by_cookie, t, f"{r.key} [cookie:{name}]"
                if r.query:  # a value we added may ask for a new token instead of using this one
                    q = clone(r, r.body or {})
                    q.query, q.body = {}, r.body
                    yield q, functools.partial(by_cookie, r=q), t, f"{r.key} [cookie:{name}]"
        # a parameter named like a token, and a token this very request hands out
        for p in r.points():
            if any(w in p[1].lower() for w in ("jwt", "token")) and not JWT.search(str(r.value(p))):
                given = next(iter(JWT.findall(base.text)), None) or next(iter(sorted(pool)), None)
                if given:
                    yield r, lambda c, x, r=r, p=p: r.send(c, me, p, x), given, scan.where(r, p)


def check(scan, r, send, token, where):
    def look(t):
        a = send(scan.client, t)
        return a.status, norm(JWT.sub("", a.text).replace(t, ""))

    # a new one each time: a program that only stores the value refuses one it already has, and takes any other
    wrong = lambda: look(f"rp{secrets.token_hex(6)}.not.atoken")
    good, junk = look(token), wrong()
    if good == junk or junk != wrong() or good[0] not in range(200, 400) or good != look(token):
        return
    scan.mark("jwt-forge", where)
    key = weak_key(token)
    if key is not None:
        scan.found("jwt-forge", where, f"이 토큰을 서명한 키가 흔한 단어 `{key}`입니다. 이 키로 아무 내용의 토큰이나 "
                   "만들 수 있습니다.", r.show())
        return
    for what, t in forgeries(token, public_keys(scan, token)):
        if look(t) == good:
            scan.found("jwt-forge", where, f"{what}도 진짜 토큰과 똑같이 받아들였습니다. 형식이 틀린 값은 거부했습니다.",
                       r.show() + f"\n\n보낸 토큰: {t[:80]!r}…")
            return


def run(scan):
    seen, todo = set(), []
    for r, send, token, where in carriers(scan):
        if (where, bool(r.query)) not in seen:
            seen.add((where, bool(r.query)))
            todo.append((r, send, token, where))
    scan.pool(check, todo[:60])
