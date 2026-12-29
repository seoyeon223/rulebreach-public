"""Find parameter names nobody told us about: send many at once, and look at what changes."""

import random
import re
import time
from urllib.parse import urlsplit

from .client import Req
from .engine import clone, norm
from .jsapi import REQUIRED
from .surface import guess

COMMON = tuple("""id user_id userid uid username user name login email password pass token key api_key q query s search
keyword term filter sort order orderby sortby dir limit offset page size count start end from to date year month
type category cat tag status state action act cmd command exec execute run do op operation func function method
file filename fileName path filepath folder document doc template tpl view layout theme style module include
load read download upload image img src source url uri link href redirect redirect_uri redirect_url return
returnUrl returnTo return_url next continue goto dest destination target callback cb jsonp host hostname domain ip ipaddress
address addr port server proxy feed site ref referrer lang locale language country region code coupon promo
discount price amount total qty quantity product product_id productId item item_id itemId order_id orderId account
account_id accountId customer customer_id group role admin debug test mode format output content text message msg
comment body title subject description data value val param input field column table db database json xml html
payload object obj session sid sessionid hash signature sign nonce state_id version v ver lastname firstname
first_name last_name phone mobile city zip gender age birth answer question otp pin number num no index idx
key_name config setting option options enable enabled preview show hide display expand fields select include_all
width height color""".split())  # noqa: SIM905
IN_SCRIPT = re.compile(r"""[?&]([A-Za-z_][\w-]{0,30})=|getElementById\(\s?["']([A-Za-z_][\w-]{1,30})["']\)"""
                       r"""|searchParams\.\w+\(\s?["']([\w-]{1,30})["']|\bname=["']([A-Za-z_][\w-]{0,30})["']""")
SIZE = 60


def names(scan):
    """Names the target itself uses come first."""
    own = {}
    for r in scan.surface.reqs.values():
        own.update(dict.fromkeys([*r.query, *(r.body or {})]))
    for path in sorted(p for p in scan.assets if p.split("?")[0].endswith((".js", ".mjs", ".html")))[:80]:
        text = scan.asset(path).text
        if len(text) < 400_000:  # a bundled library would only add noise
            for m in IN_SCRIPT.finditer(text):
                own[next(g for g in m.groups() if g)] = None
    own.update(dict.fromkeys(scan.surface.fields))
    return list(dict.fromkeys([*list(own)[:240], *COMMON]))


def probe(scan, r, known):
    """Add to R the parameters that change its answer."""
    me = scan.me()

    known = [n for n in known if n != scan.surface.routes.get(r.path.split("?")[0])]
    left = [70]  # a page that never answers the same way twice would take thousands

    def ask(chosen):
        left[0] -= 1
        first = random.randint(1000, 8000) * 1000
        sent = {n: first + i for i, n in enumerate(chosen)}
        q = Req(r.method, r.path, dict(r.path_params), {**r.query, **sent}, r.body, r.kind, headers=dict(r.headers))
        a = q.send(scan.client, me)
        text = a.text
        back = [n for n, v in sent.items() if str(v) in text or str(v) in str(a.headers)]
        for v in sent.values():
            text = text.replace(str(v), "")
        return (a.status, a.header("location").split("?")[0], norm(text)), back, a

    junk = [f"rpzz{i}" for i in range(SIZE)]
    (one, echo, a), (two, _, _) = ask(junk), ask(junk)
    if a.status in (0, 401, 403, 405) or echo:
        return []  # everything is echoed: an echo would prove nothing
    steady = one == two
    found = []

    def named(answer):
        """Names an error message asks for."""
        text = answer.text[:4000] if answer.status in (400, 422, 500) else ""
        return [n for p in REQUIRED for n in p.findall(text) if 1 < len(n) < 30
                and n.lower() not in ("request", "parameter", "field", "body", "value", "this", "it")]

    def look(chosen):
        sig, back, _ = ask(chosen)
        found.extend(back)
        rest = [n for n in chosen if n not in back]
        if not steady or sig == one or not rest or left[0] < 0:
            return
        if len(rest) == 1:
            if ask(rest)[0] == sig and ask([junk[0]])[0] == one:
                found.append(rest[0])
            return
        if back and ask(rest)[0] == one:
            return
        look(rest[:len(rest) // 2])
        look(rest[len(rest) // 2:])

    for n in named(a):
        r.query.setdefault(n, guess(n))
        found.append(n)
    if found:
        one = ask(junk)[0]
        steady = one == ask(junk)[0]
    for i in range(0, len(known), SIZE):
        look([n for n in known[i:i + SIZE] if n not in found and n not in r.query])
        if len(found) > 12:  # it reacts to anything
            return []
    return list(dict.fromkeys(found))


STATEMENT = re.compile(r"\bSELECT\b.{1,6000}?\bFROM\b\s*[\\\"`\[\w].{0,6000}?\b(WHERE|JOIN|ORDER BY|GROUP BY|LIMIT)\b", re.DOTALL)


def tells(scan, r, name):
    """A switch left in the program, such as ?debug=true, that prints the statements it runs."""
    where, p = scan.where(r, ("query", name)), ("query", name)
    scan.mark("debug-error", where)
    q = Req(r.method, r.path, dict(r.path_params), {k: v for k, v in r.query.items() if k != name}, None, r.kind, headers=dict(r.headers))
    if STATEMENT.search(q.send(scan.client, scan.me()).text):
        return
    a = q.send(scan.client, scan.me(), p, "true")
    m = STATEMENT.search(a.text)
    if m:
        scan.found("debug-error", where, f"주소에 `{name}=true`를 붙이자 서버가 실행하는 SQL 문장이 응답에 나왔습니다.",
                   q.show(p, "true", session=scan.me()), m.group(0)[:600])


SWITCHES = ["debug", "_debug", "trace", "verbose", "dev", "test", "testing", "profile", "profiler", "explain", "sql", "show_sql"]


def switches(scan, limit=300):
    """All the usual names at once, so every address gets asked, and one by one only where that shows something."""
    def one(scan, r):
        bare = Req(r.method, r.path, {}, {}, None, r.kind, headers=dict(r.headers))
        for base in (bare, r) if r.query else (bare,):  # many filters at once may fail, and none may be too few
            q = Req(r.method, r.path, {}, {**base.query, **dict.fromkeys(SWITCHES, "true")}, None, r.kind, headers=dict(r.headers))
            if STATEMENT.search(q.send(scan.client, scan.me()).text):
                for n in SWITCHES:
                    tells(scan, base, n)
                return

    scan.pool(one, [r for r in scan.surface.reqs.values() if r.method == "GET" and not r.path_params][:limit])


PLACES = """info status health healthz debug test admin config settings env version users user accounts account profile me
members orders products items posts notes messages files upload uploads download export import logs log backup reports
report stats metrics search data list all internal private secret secrets keys token tokens session sessions roles
permissions graphql docs swagger ping echo dev old beta console dashboard manage management system server invoices
payments transactions customers employees feedback comments""".split()  # noqa: SIM905


def unlinked(scan):
    """Addresses that nothing links to, next to the ones we know."""
    tops = {"": 0}
    for r in scan.surface.reqs.values():
        m = re.match(r"(/(?:[\w-]*api|rest|app|service|services)(?:/v\d+)?)(?=/)", r.path)
        if m:
            tops[m.group(1)] = tops.get(m.group(1), 0) + 1
    for top in list(tops):  # the version before this one
        v = re.search(r"/v([2-9])$", top)
        if v:
            tops.setdefault(top[:-1] + str(int(v.group(1)) - 1), 1)
    tops = ["", *sorted((t for t in tops if t), key=lambda t: -tops[t])[:4]]
    me, known = scan.me(), {r.path.rstrip("/") for r in scan.surface.reqs.values()}
    missing = {}
    for t in tops:
        a = scan.client.send("GET", f"{t}/rpnone7391", me)
        missing[t] = a.status, norm(a.text, "rpnone7391")
    found = []

    def look(scan, top, word):
        path = f"{top}/{word}"
        if path in known or missing[top][0] in range(200, 300):  # it answers everything
            return
        a = scan.client.send("GET", path, me)
        if a.status in range(300, 400) and urlsplit(a.header("location")).path == path + "/":  # it is a folder
            path += "/"
            a = scan.client.send("GET", path, me)
        if a.ok and a.body and (a.status, norm(a.text, word)) != missing[top]:
            found.append(Req("GET", path, source="guess"))

    scan.pool(look, [(t, w) for t in tops for w in PLACES])
    for r in found:
        scan.surface.add(r)
    if found:
        scan.surface.notes.append("아무 데서도 연결하지 않은 주소를 찾음: " + ", ".join(sorted(r.path for r in found)[:12]))


DOORS = ("admin", "login", "dashboard", "app", "user", "account", "console", "panel", "manage", "home", "web", "ui")


def doors(scan):
    """The front page leads nowhere: try the usual names of the page behind it."""
    out, none = [], scan.client.send("GET", "/rpnone7391", scan.me())
    for word in DOORS:
        path = f"/{word}"
        a = scan.client.send("GET", path, scan.me())
        if a.status in range(300, 400) and urlsplit(a.header("location")).path == path + "/":
            path += "/"
            a = scan.client.send("GET", path, scan.me())
        if a.ok and "html" in a.kind and path not in scan.surface.pages and norm(a.text, path) != norm(none.text, "/rpnone7391"):
            out.append(path)
    return out


def last_part(scan):
    """/release/latest answers for any other word too: then the word is a value, not an address."""
    n, until = 0, time.time() + (scan.client.deadline - time.time()) / 10
    for r in list(scan.surface.reqs.values()):
        if time.time() > until:
            break
        parts = r.path.rstrip("/").split("/")
        if r.method != "GET" or r.query or r.path_params or len(parts) < 4 or "." in parts[-1] or r.source == "code":
            continue
        head = "/".join(parts[:-1])
        used, odd, none = (scan.client.send("GET", p, scan.me()) for p in (
            r.path, f"{head}/rpnone7391", f"{head}/rpnone7391/rpnone7391"))
        if not used.ok or odd.status != used.status or odd.text == none.text or "html" in used.kind:
            continue
        name = re.sub(r"\W", "_", parts[-2]) + "_value"
        q = Req("GET", f"{head}/{{{name}}}", {name: parts[-1]}, headers=dict(r.headers), source=r.source)
        if q.key not in scan.surface.reqs:
            del scan.surface.reqs[r.key]
            scan.surface.reqs[q.key] = q
            n += 1
    if n:
        scan.surface.notes.append(f"주소의 마지막 단어가 입력값인 요청 {n}개를 찾음")


KIND = re.compile(r"type|mode|kind|format|style|layout|template|view", re.IGNORECASE)


def kinds(scan, r, known):
    """?type=8 may be another program than ?type=1, and take other parameters."""
    base = scan.baseline(r)
    if r.path_params or not base.ok:
        return
    name = next((k for k in r.query if KIND.fullmatch(k)), None)
    if name is None:
        if "json" in base.kind or len(r.query) > 6 or not base.body:
            return
        # a value it does not know may count as the first one, so its name does not show in the search above
        same = norm(clone(r, r.body, {**r.query, "rpzz": "2"}).send(scan.client, scan.me()).text)
        name = next((k for k in ("type", "mode", "format", "kind", "style", "view") if (
            a := clone(r, r.body, {**r.query, k: "2"}).send(scan.client, scan.me())).ok and norm(a.text) != same), None)
    if name is None:
        return
    shapes = {}
    for v in range(10):
        a = clone(r, r.body, {**r.query, name: str(v)}).send(scan.client, scan.me())
        if a.ok:
            shapes.setdefault(re.sub(r"\d+|>[^<]*<", "", a.text), str(v))
    if len(shapes) < 2:
        return
    for v in list(shapes.values())[:9]:
        x = clone(r, r.body, {**r.query, name: v})
        new = [n for n in probe(scan, x, known) if n not in r.query]
        if new:
            r.query = {**r.query, name: v, **{n: guess(n) for n in new}}
            scan.base_cache.pop((r.key, r.filled), None)
            return


def run(scan, limit=260):
    """Look at the GET requests that show no parameter of their own."""
    unlinked(scan)
    last_part(scan)
    switches(scan)
    known, added, often = names(scan), [], {}
    bare = [r for r in scan.surface.reqs.values() if r.method == "GET" and len(r.query) < 7 and not r.path_params]
    if len(bare) > limit:  # what answers with a page or a picture may show what it is given
        first = {r.key: scan.baseline(r) for r in bare}
        bare.sort(key=lambda r: (not first[r.key].ok, "json" in first[r.key].kind))
        bare = bare[:limit]
    bare = sorted(bare, key=lambda r: (bool(r.headers), len(r.query)))  # those that show no parameter come first

    room, now = scan.client.count + scan.client.max_requests // 5, time.time()
    left = scan.client.deadline - now  # a slow target answers only some thousand requests in all
    if len(scan.from_code) > 9:  # the code named the values already: guess only for a while, and there where it did not
        bare.sort(key=lambda r: r.key in scan.from_code)
        left /= 3

    def one(scan, r):
        if scan.client.count > room or time.time() > now + left / 5:
            return
        for n in probe(scan, r, known):
            seen = scan.surface.values.get(n.lower())
            if n not in r.query:
                tells(scan, r, n)
            often[n] = often.get(n, 0) + 1
            if n in r.query or often[n] > 8:  # every page takes it, and says the same about it
                continue
            fine, others = scan.baseline(r).ok, dict(r.query)
            added.append(n)
            for value in dict.fromkeys((seen[0] if seen else guess(n), 1)):
                r.query = {**others, n: value}
                if not fine or r.send(scan.client, scan.me()).ok:
                    break
            else:  # it takes neither: next to other parameters it would close them to us
                r.query = others or r.query
        scan.base_cache.pop((r.key, r.filled), None)

    def two(scan, r):
        if scan.client.count < room and time.time() < now + left / 4:
            kinds(scan, r, known)

    scan.pool(one, bare)
    scan.pool(two, bare)
    if added:
        scan.surface.notes.append(f"화면이나 문서에 없던 주소 값 이름 {len(added)}개를 응답 변화로 찾음")
