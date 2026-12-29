"""Who may do what: anonymous, one user against another, login, tokens and sessions."""

import json
import re
import secrets
from urllib.parse import quote, urljoin

from .client import Req, Session
from .engine import JWT, LOGIN, REGISTER, WHO, clone, norm, set_cookies
from .forge import forgeries, public_keys, unb64, weak_key
from .injection import cut, is_login, shown
from .surface import (
    DANGER,
    FILLED,
    IDLIKE,
    ONE_TIME,
    Page,
    Surface,
    also_called,
    changes_password,
    read_page,
    template,
)

SECRET_KEY = re.compile(r"^(password|passwd|pwd|pw_?hash|password_?hash|secret|api_?key|private_?key|"
                        r"access_?token|refresh_?token|totp_?secret|ssn|card_?number)$", re.IGNORECASE)
LIMIT = re.compile(r"^(limit|size|page_?size|per_?page|count|take)$", re.IGNORECASE)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
ADMIN = re.compile(r"admin|manage|internal|_debug|backoffice|staff|/config|/configuration|/metrics", re.IGNORECASE)
ADMIN_PATHS = ("/admin", "/admin/", "/administrator", "/api/admin", "/api/admin/users", "/api/users",
               "/api/Users", "/users", "/manage", "/dashboard/admin", "/internal", "/api/config",
               "/rest/admin/application-configuration", "/api/v1/users", "/api/v1/admin")
PRIVILEGE = {"admin": True, "is_admin": True, "isAdmin": True, "role": "admin", "roles": ["admin"],
             "is_staff": True, "is_superuser": True, "verified": True, "plan": "premium"}


def walk(data, depth=0):
    if depth > 8:
        return
    if isinstance(data, dict):
        for k, v in data.items():
            yield k, v
            yield from walk(v, depth + 1)
    elif isinstance(data, list):
        for x in data[:200]:
            yield from walk(x, depth + 1)


def words_of_pages(data):
    """The words of the pages in one language: "password": "Password"."""
    texts = [v for v in data.values() if isinstance(v, str)]
    return len(texts) > 60 and sum(" " in v for v in texts) * 3 > len(texts) or \
        len(texts) > 20 and sum(k.lower() == v.lower() or " " in str(k) for k, v in data.items() if isinstance(v, str)) * 2 > len(texts)


def without_words(data, depth=0):
    if isinstance(data, dict):
        return {} if words_of_pages(data) else {k: without_words(v, depth + 1) if depth < 8 else v for k, v in data.items()}
    if isinstance(data, list):
        return [without_words(x, depth + 1) if depth < 8 else x for x in data[:200]]
    return data


def secrets_in(data):
    """Names of the fields in DATA that hold a secret."""
    return sorted({k for k, v in walk(without_words(data)) if SECRET_KEY.match(str(k)) and v and isinstance(v, str)
                   and not re.fullmatch(r"\**", v)})


def exposure(scan, r):
    if r.method != "GET":
        return
    a = r.send(scan.client)
    if a.status == 0:
        return
    where = scan.where(r)
    scan.mark("data-exposure", where)
    data = a.json()
    if a.ok and data is None and scan.accounts and (what := archive(a, r.path)):
        scan.found("data-exposure", where, f"로그인하지 않고 {what} 파일을 받았습니다.", r.show(),
                   f"Content-Type: {a.kind}\nContent-Disposition: {a.header('content-disposition')}\n({len(a.body)}바이트)", "critical")
        return
    if not a.ok or data is None:
        members(scan, r, where)
        return
    if isinstance(data, dict) and data.get("paths") and (data.get("openapi") or data.get("swagger")):
        return  # the description of the API: what is in it are examples
    keys = secrets_in(data)
    mails = set(EMAIL.findall(a.text))
    if keys:
        scan.found("data-exposure", where, "로그인 없이 받은 응답에 " + ", ".join(f"`{k}`" for k in keys)
                   + " 값이 들어 있습니다.", r.show(), hide(a.text), "critical")
    elif len(mails) >= 3:
        scan.found("data-exposure", where, f"로그인 없이 받은 응답에 이메일 주소 {len(mails)}개가 "
                   "들어 있습니다.", r.show(), hide(a.text), "medium")


KEPT = re.compile(r"back-?up|dump|snapshot|export|database|(?<![a-z])db(?![a-z])", re.IGNORECASE)
PACKED = {b"PK\x03\x04": "zip", b"\x1f\x8b": "gzip", b"SQLite format 3": "SQLite", b"PGDMP": "PostgreSQL", b"-- MySQL dump": "MySQL"}


def archive(a, path):
    """The answer is a copy of the data, and its name says so."""
    kind = next((name for start, name in PACKED.items() if a.body.startswith(start)), None)
    return kind and KEPT.search(path + " " + a.header("content-disposition")) and f"백업({kind})"


def members(scan, r, where):
    """What every member can read about the others."""
    user = next(iter(scan.users()), None)
    if user is None or r.key in scan.admin_only:
        return
    a = r.send(scan.client, user.get(scan.client))
    mails = {m for m in EMAIL.findall(a.text) if m not in map(str, user.ids.values())
             } if a.ok and a.json() is not None else ()
    if len(mails) >= 3:
        scan.found("data-exposure", where, f"일반 사용자로 로그인하면 다른 사람의 이메일 주소 {len(mails)}개가 응답에 "
                   "들어 있습니다. 화면에 필요한 값인지 확인해야 합니다.", r.show(session=user.session), hide(a.text), "low",
                   title="다른 사용자의 이메일이 응답에 들어 있음")


def hide(text):
    return re.sub(r'("(?:pass\w*|\w*secret|\w*token|\w*key)"\s*:\s*")[^"]+', r"\1(가림)", text[:900])


REFUSES = re.compile(r"unauthori[sz]ed|not authori[sz]ed|forbidden|(access|permission)[ _-]denied|no permission|not allowed|"
                     r"(please|must|need to) (sign|log)[ -]?in|not (logged|signed) in|login required|not found|권한|로그인",
                     re.IGNORECASE)


def refusal(data):
    """Some programs say no with HTTP 200, and only the text of the answer tells."""
    if not isinstance(data, dict):
        return False
    if len(data) == 1 and isinstance(inner := next(iter(data.values())), dict):  # {"response": {"result": "error"}}
        return bool(ERROR.fullmatch(str(inner.get("result", inner.get("status"))))) or refusal(inner)
    if str(data.get("code", data.get("status"))) in ("401", "403") and not data.get("data"):
        return True
    flags = [data.get(k) for k in ("ok", "success")]
    failed = False in flags or bool(data.get("error")) or str(data.get("status")).lower() in ("error", "fail", "failed")
    said = " ".join(str(data[k]) for k in ("msg", "message", "error", "detail") if isinstance(data.get(k), str))
    return (failed or not data.get("data")) and bool(REFUSES.search(said))


ERROR = re.compile(r"error|fail(ed|ure)?|denied", re.IGNORECASE)
NOBODY = re.compile(r"anonymous|guest|visitor|public|nobody", re.IGNORECASE)
ENVELOPE = re.compile(r"status|code|q?time|took|duration|elapsed|timestamp|success|ok|message|msg|request_?id|path", re.IGNORECASE)


def empty(data):
    """An answer with nothing in it that an administrator would want to hide: only how the request went, or that
    nobody is logged in."""
    if not isinstance(data, dict):
        return False
    inside = [(k, v) for k, v in walk(data) if not isinstance(v, (dict, list)) and v not in (None, "")]
    if all(ENVELOPE.fullmatch(str(k)) for k, _ in inside):
        return True
    return any(re.fullmatch(r"(?i)(user_?|login_?|display_?)?(id|name|login)|user", str(k)) and NOBODY.fullmatch(str(v))
               for k, v in data.items())


def admin(scan, r):
    if r.method != "GET" or not ADMIN.search(r.path):
        return
    where = scan.where(r)
    for who in (None, scan.me()) if scan.users() else (None,):
        a = r.send(scan.client, who)
        if a.status == 0:
            return
        scan.mark("admin-access", where)
        if who is None and not re.search(r"admin|manage|internal|staff|backoffice", r.path, re.IGNORECASE) and not secrets_in(a.json()):
            continue  # the page itself needs some settings before anybody logs in
        if a.ok and a.json() not in (None, [], {}) and not refusal(a.json()) and not empty(a.json()) and len(a.body) > 40 and a.text != scan.missing.text:
            scan.found("admin-access", where,
                       ("로그인하지 않고" if who is None else "일반 사용자로 로그인해")
                       + " 관리용 주소에서 자료를 받았습니다.", r.show(session=who), hide(a.text))
            return


# -- one user against another


def owned(scan, account):
    """GET requests that show ACCOUNT's own data, with the values that make them so."""
    s = account.get(scan.client)
    mine = {k.lower(): v for k, v in account.ids.items()}
    for k, v in jwt_claims(s).items():
        if WHO.match(k) and isinstance(v, (str, int)):
            mine.setdefault(k.lower(), v)
    # what the target itself says about this account
    seen = {}
    for obj in objects(account.last.json() if account.last else None):  # the login answer
        for k, v in obj.items():
            if isinstance(v, (str, int)) and not isinstance(v, bool) and len(str(v)) < 60:
                seen.setdefault(str(k).lower(), []).append(v)
    for r in list(scan.surface.reqs.values()):
        if r.method != "GET" or r.path_params:
            continue
        data = r.send(scan.client, s).json()
        for obj in objects(data):
            low = {str(k).lower(): v for k, v in obj.items()}
            hit = [v for v in low.values() if isinstance(v, str) and v and v in
                   [str(x) for x in mine.values()]]
            if hit:
                for k, v in low.items():
                    if isinstance(v, (str, int)) and not isinstance(v, bool) and v != "":
                        seen.setdefault(k, [])
                        if v not in seen[k]:
                            seen[k].append(v)
    return mine, seen


def only_mine(scan, a, b, seen):
    """Lists that show A and B different records are personal: add A's to SEEN, and return the values
    long enough to recognise again."""
    found = set()
    for r in list(scan.surface.reqs.values()):
        if r.method != "GET" or r.path_params:
            continue
        one, two, anon = (r.send(scan.client, s) for s in (a.get(scan.client), b.get(scan.client), None))
        if not one.ok or not two.ok or anon.ok:
            continue
        for obj in objects(one.json()):
            for k, v in obj.items():
                if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v) \
                        and json.dumps(v) not in two.text:
                    at = seen.setdefault(str(k).lower(), [])
                    if v not in at:
                        at.append(v)
                    if len(str(v)) > 7 and not re.match(r"\d{4}-\d\d-\d\d", str(v)):
                        found.add(str(v))
    return found


def objects(data, depth=0):
    if depth > 6:
        return
    if isinstance(data, dict):
        yield data
        for v in data.values():
            yield from objects(v, depth + 1)
    elif isinstance(data, list):
        for x in data[:100]:
            yield from objects(x, depth + 1)


def candidates(name, path, mine, seen):
    """Values of the first user that fit the path parameter NAME."""
    n = name.lower()
    base = re.sub(r"_?id$", "", n)
    out = [v for x in also_called(name, path) for v in seen.get(x, [])] + ([mine[n]] if n in mine else [])
    if n.endswith("id"):
        out += seen.get("id", []) + seen.get("bid", []) + ([mine["id"]] if "id" in mine else [])
        out += seen.get(base + "id", []) + seen.get("uuid", [])
    uniq = []
    for v in out:
        if v not in uniq:
            uniq.append(v)
    # some records are asked for by their name or number instead
    other = [v for k in ("no", "number", "num", "seq", "slug", "code", "name", "title") for v in seen.get(k, [])[:2]]
    return uniq[:6] + [v for v in dict.fromkeys(other) if v not in uniq][:6]


def saved(answer):
    """Forms of server-made pages answer with the way to the next page."""
    return answer.ok or answer.status in (302, 303) and not LOGIN.search(answer.header("location") or "")


def create_own(scan, account, seen):
    """Save something as ACCOUNT through every create request. Returns the unique values used."""
    marks = set()
    for r in scan.safe() if "write" not in scan.deny else ():
        if r.method != "POST" or not r.body or LOGIN.search(r.path) or REGISTER.search(r.path):
            continue
        body = {k: ("http://example.com/" if v.startswith(("http:", "https:")) else "") + f"rps{secrets.token_hex(4)}"
                for k, v in r.body.items()
                if isinstance(v, str) and k not in r.renew and "mail" not in k.lower() and "pass" not in k.lower()}
        a = r.send(scan.client, account.get(scan.client), body=body)
        said = a.json() if a.ok else None
        refused = not saved(a) or isinstance(said, dict) and (said.get("errors") or said.get("error"))
        if refused and any(k in body and v != FILLED for k, v in r.body.items()):
            # some fields must name things that exist: keep those
            body = {k: v for k, v in body.items() if r.body[k] == FILLED}
            a = r.send(scan.client, account.get(scan.client), body=body)
        if saved(a):
            marks |= {v.rsplit("/", 1)[-1] for v in body.values()}
            for obj in [body, *objects(a.json())]:
                for k, v in obj.items():
                    if isinstance(v, (str, int)) and not isinstance(v, bool) and v != "":
                        seen.setdefault(str(k).lower(), []).insert(0, v)
    return marks


def idor_read(scan):
    users = scan.users()
    if len(users) < 2:
        why = "계정이 두 개 필요함 (범위 파일의 accounts에 적거나, 가입 기능을 찾으면 자동으로 만듦)"
        for c in ("idor-read", "idor-write"):
            scan.skip(c, why)
        return
    a, b = users[:2]
    mine, seen = owned(scan, a)
    private = only_mine(scan, a, b, seen)
    marks = create_own(scan, a, seen)
    create_own(scan, b, {})  # what only one of them has cannot be compared with the other's
    lists = [clone(r, r.body, query={k: 100 if LIMIT.match(k) else v for k, v in r.query.items()}).send(
                 scan.client, b.get(scan.client)).text
             for r in list(scan.surface.reqs.values()) if r.method == "GET" and not r.path_params]
    theirs = {str(v) for v in b.ids.values()}
    names = {str(v) for k, v in mine.items() if WHO.match(k) and len(str(v)) > 3}
    for r in list(scan.surface.reqs.values()):
        if r.method != "GET" or not (r.path_params or any(WHO.match(k) or k.lower().endswith("id")
                                                          for k in r.query)):
            continue
        points = [("path", k) for k in r.path_params] or [("query", k) for k in r.query]
        for p in points[:1]:
            for v in candidates(p[1], r.path, mine, seen):
                if str(v) in theirs:
                    continue
                own = r.send(scan.client, a.get(scan.client), p, v)
                if not own.ok or len(own.body) < 3:
                    continue
                where = scan.where(r, p)
                scan.mark("idor-read", where)
                other = r.send(scan.client, b.get(scan.client), p, v)
                anon = r.send(scan.client, None, p, v)
                none = r.send(scan.client, b.get(scan.client), p, "99999991" if str(v).isdigit()
                              else "rpnobody77")
                if not other.ok or norm(other.text) != norm(own.text) or \
                        norm(none.text, "rpnobody77") == norm(other.text, str(v)):
                    continue
                told = [n for n in (names | marks | private) - {str(v)} if n in own.text]
                if told and all(any(n in text for text in lists) for n in told):
                    continue  # every user sees these values in a list anyway
                if not (told or not anon.ok and owner_field(own.json(), mine, seen)):
                    continue
                scan.found("idor-read", where,
                           f"{b.name}(으)로 로그인해 {a.name}의 자료(`{v}`)를 요청하자 본인이 볼 때와 "
                           "같은 내용이 나왔습니다."
                           + (" 로그인하지 않아도 보입니다." if anon.ok else ""),
                           r.show(p, v, session=b.session), hide(other.text),
                           "medium" if anon.ok else "")
                break


PEOPLE = re.compile(r"/(users?|members?|people|profiles?|authors?|u|@[^/]+)(/|$)", re.IGNORECASE)


def words(html):
    text = re.sub(r"<(script|style|select)\b.*?</\1>|<[^>]+>", " ", html, flags=re.DOTALL | re.IGNORECASE)
    return {w for w in re.findall(r"[^\W_]{3,}", text)}


RECORD = re.compile(r"(?i)(?<![a-z])(orders?|invoices?|receipts?|bookings?|reservations?|payments?|tickets?|messages?|statements?)(?![a-z])")


def linked_idor(scan):
    """Pages made on the server: a link only one account is shown, opened by the other one."""
    users = scan.users()
    if len(users) < 2:
        return
    a, b = users[:2]
    links, shown_to = [{}, {}], [set(), set()]
    for who, mine, told_here in zip((a, b), links, shown_to, strict=True):
        # each account starts from pages that are the same for all, and opens only the records it is shown there
        todo, opened = [p for p in scan.surface.pages if "?" not in p and not template(p)[1]][:60], {}
        for path in todo:
            page = scan.client.send("GET", path, who.get(scan.client))
            if page.ok and "html" in page.kind:
                told_here |= words(page.text)
                for to in read_page(Surface(), scan.client.base, path, page.text):
                    to = to.split("#")[0]
                    shape, params = template(to.split("?")[0])
                    if params or re.search(r"[?&]\w*id=", to):
                        mine.setdefault(re.sub(r"=[^&]*", "=", to) if not params else shape, set()).add(to)
                        if params and to not in todo and opened.get(shape, 0) < 2 and len(todo) < 90 and not DANGER.search(to):
                            opened[shape] = opened.get(shape, 0) + 1
                            todo.append(to)  # the page of a record leads to its copies and files
                for f in Page(page.text).forms:  # a list to choose one of our own records from
                    to = urljoin(scan.client.base + path, f["action"] or path)
                    if f["method"] != "GET" or not to.startswith(scan.client.base + "/"):
                        continue
                    to = to[len(scan.client.base):].split("?")[0]
                    for name, values in f["choices"].items():
                        mine.setdefault(f"{to}?{name}=", set()).update(
                            f"{to}?{name}={quote(v)}" for v in values if IDLIKE.match(v))
    for shape in sorted(links[0]):
        theirs = links[1].get(shape, set())
        his, hers = sorted(links[0][shape] - theirs), sorted(theirs - links[0][shape])
        if not hers and RECORD.search(shape):  # the second account has none yet: what it sees of the list will do
            hers = [shape.partition("?")[0].split("{")[0].rstrip("/") or "/"]
        if not his or not hers or PEOPLE.search(shape) or DANGER.search(shape):
            continue  # other people's profiles are usually meant to be seen
        every = words(scan.client.send("GET", "/", a.get(scan.client)).text)
        page, _, query = shape.partition("?")
        where = f"GET {page}" + (f" [query:{query.split('&')[0][:-1]}]" if query else f" [path:{next(iter(template(his[0].split('?')[0])[1]))}]")
        other = [scan.client.send("GET", hers[0], b.get(scan.client)) for _ in range(2)]
        for mine_only in his[:3]:  # one of them may hold nothing yet
            own = [scan.client.send("GET", mine_only, a.get(scan.client)) for _ in range(2)]
            if not all(x.ok for x in own):
                continue
            scan.mark("idor-read", where)
            # what only the first account's record says
            told = (words(own[0].text) & words(own[1].text)) - words(other[0].text) - words(other[1].text)
            told -= shown_to[1]  # the second one has the same on pages of its own
            told -= every  # the cart or the name in the corner of every page
            told -= set(re.findall(r"\w+", " ".join([mine_only, *map(str, a.ids.values()), *scan.own()])))
            taken = scan.client.send("GET", mine_only, b.get(scan.client))
            for _ in range(3):  # pages also show something picked at random, which is no part of the record
                if not told or not taken.ok or told <= words(taken.text):
                    break
                told &= words(scan.client.send("GET", mine_only, a.get(scan.client)).text)
            if told and taken.ok and told <= words(taken.text) and not (
                    told & words(scan.client.send("GET", mine_only).text)):
                scan.found("idor-read", where, f"{a.name}의 화면에만 나오는 주소 `{mine_only}`를 {b.name}(으)로 로그인해 열자 "
                           f"{a.name}이(가) 볼 때만 나오던 내용이 그대로 나왔습니다. {b.name}이(가) 자기 주소 `{hers[0]}`를 열면 내용이 다릅니다.",
                           f"GET {mine_only}\n(로그인: {b.name})", hide(taken.text))
                break


def owner_field(data, mine, seen):
    ids = {str(x) for x in [mine.get("id"), *seen.get("userid", []), *seen.get("user_id", [])] if x}
    for obj in objects(data):
        for k, v in obj.items():
            if re.fullmatch(r"(user|owner|customer|account|author)_?(id)?", str(k), re.IGNORECASE) \
                    and str(v) in ids:
                return True
    return False


def idor_write(scan):
    users = scan.users()
    if len(users) < 2:
        return
    a, b = users[:2]
    mine, seen = owned(scan, a)
    writes = [r for r in scan.surface.reqs.values() if r.writes and r.path_params and r.body]
    for r in writes:
        p = ("path", next(iter(r.path_params)))
        if r.source == "request" and r.kind == "form" and changed_page(scan, r, p, a, b):
            continue
        for v in candidates(p[1], r.path, mine, seen)[:8]:
            if scan.has("idor-write", scan.where(r, p)):
                break
            where = scan.where(r, p)
            pw = next((k for k in r.body if "pass" in k.lower()), None)
            if pw:
                new = "Rp-taken-" + secrets.token_hex(3)
                before = a.enter(scan.client)[0]
                if not before:
                    continue
                res = r.send(scan.client, b.get(scan.client), p, v, body={pw: new})
                if res.status == 0:
                    continue
                scan.mark("idor-write", where)
                field = next((k for k in a.login.body if "pass" in k.lower()), pw)
                if a.enter(scan.client, {field: new})[0]:
                    scan.found("idor-write", where,
                               f"{b.name}(으)로 {a.name}의 비밀번호를 바꾼 뒤, 새 비밀번호로 "
                               f"{a.name}에 로그인했습니다.",
                               r.show(p, v, {pw: new}, b.session), shown(res))
                    a.login.body[field] = new
                break
            text = next((k for k, x in r.body.items() if isinstance(x, str)), None)
            if not text:
                break
            mark = f"rp{secrets.token_hex(4)}" + ("@example.com" if "mail" in text.lower() else "")
            res = r.send(scan.client, b.get(scan.client), p, v, body={text: mark})
            if res.status:
                scan.mark("idor-write", where)
            if not res.ok:
                continue
            s = a.get(scan.client)
            reads = [x for x in scan.surface.reqs.values() if x.method == "GET"]
            same = [x for x in reads if x.path == r.path]
            for x in same + [x for x in reads if not x.path_params and x not in same]:
                got = x.send(scan.client, s, *((p, v) if x in same else ()))
                obj = next((o for o in objects(got.json()) if mark in map(str, o.values())), None)
                owner = obj and ({str(q) for q in mine.values() if len(str(q)) > 3}
                                 & set(map(str, obj.values()))
                                 or owner_field(obj, mine, seen))
                if owner:
                    scan.found("idor-write", where, f"{b.name}(으)로 {a.name}의 `{text}` 값을 바꿨고, "
                               f"{a.name}(으)로 다시 읽자 바뀐 값이 나왔습니다.",
                               r.show(p, v, {text: mark}, b.session), hide(got.text))
                    break


TEXT = re.compile(r"name|title|subject|text|memo|desc|bio|about|address|comment|note|message|content", re.IGNORECASE)


def changed_page(scan, r, p, a, b):
    """The first account's browser sent this about a record of its own. The second one sends it, and the pages that only
    the first account gets show the change."""
    text = next((k for k, x in r.body.items() if isinstance(x, str) and TEXT.search(k) and not ONE_TIME.search(k)), None)
    if not text or changes_password(r):
        return False
    where, mark = scan.where(r, p), "rp" + secrets.token_hex(4)
    res = r.send(scan.client, b.get(scan.client), body={text: mark})
    if res.status not in range(200, 400):
        return False
    scan.mark("idor-write", where)
    for path in [x for x in scan.surface.pages if "?" not in x and not re.search(r"\d", x)][:60]:
        if mark in scan.client.send("GET", path, a.get(scan.client)).text \
                and mark not in scan.client.send("GET", path, b.get(scan.client)).text:
            scan.found("idor-write", where, f"{b.name}(으)로 {a.name}의 자료(`{r.value(p)}`)에 `{text}` 값을 보내자, {a.name}에게만 "
                       f"보이는 `{path}` 화면의 내용이 바뀌었습니다.", r.show(body={text: mark}, session=b.session), shown(res))
            r.send(scan.client, a.get(scan.client))  # as it was
            return True
    return False


def anon_write(scan, r):
    """Change one text of an existing record without logging in, read it back, and restore it."""
    if r.method not in ("PUT", "PATCH") or not r.path_params or not r.body or r.kind != "json":
        return
    read = scan.surface.reqs.get(f"GET {r.path}")
    if read is None:
        return
    p = ("path", list(r.path_params)[-1])
    v = read.value(p)

    def record():
        data = read.send(scan.client, scan.me(), p, v).json()
        return next((o for o in objects(data) if any(str(o.get(k)) == str(v) for k in ("id", "_id"))),
                    None)

    before = record()
    field = next((k for k in r.body if isinstance((before or {}).get(k), str) and before[k]
                  and not re.search(r"mail|pass|url|image|date|_at$", k, re.IGNORECASE)), None)
    if field is None:
        return
    where, mark = scan.where(r, p), "rp" + secrets.token_hex(4)

    def put(value):
        return scan.client.send(r.method, r.build(p, v)[1], None, {"Content-Type": "application/json"},
                                json.dumps({field: value}).encode())

    a = put(mark)
    if a.status == 0:
        return
    scan.mark("anon-write", where)
    after = record()
    if after and after.get(field) == mark:
        put(before[field])
        scan.found("anon-write", where, f"로그인하지 않고 `{field}` 값을 바꾼 뒤 다시 읽자 바뀐 값이 "
                   "나왔습니다. 확인한 뒤 원래 값으로 되돌렸습니다.",
                   f"{r.method} {r.build(p, v)[1]}\nContent-Type: application/json\n\n"
                   + json.dumps({field: mark}), hide(a.text))


OWNER = re.compile(r"^(user|owner|author|customer|account|member|basket|cart)(_?(id|name|email))?$|^email$",
                   re.IGNORECASE)


def owner_forge(scan):
    """Save something as the second user while naming the first one as its owner."""
    users = scan.users()
    if len(users) < 2:
        scan.skip("owner-forge", "계정이 두 개 필요함")
        return
    a, b = users[:2]
    mine, seen = owned(scan, a)
    mine_b, seen_b = owned(scan, b)
    for r in scan.safe():
        if not r.writes or not r.body or LOGIN.search(r.path) or REGISTER.search(r.path):
            continue
        for k in r.body:
            if not OWNER.match(k) or "mail" in k.lower() and re.search(r"profile|account|users?(/|$)|/me(/|$)|settings", r.path):
                continue  # the address in one's own profile is not an owner
            flat = re.sub(r"_", "", k.lower())
            theirs = {str(x) for x in [*mine_b.values(), *seen_b.get(k.lower(), []),
                                       *seen_b.get(flat, [])]}
            options = [mine.get(k.lower()), *seen.get(k.lower(), []), *seen.get(flat, [])]
            if flat.endswith("id"):
                options += seen.get(flat[0] + "id", [])  # basketId is often written bid
            if flat in ("userid", "ownerid", "authorid", "customerid", "accountid"):
                options.append(mine.get("id"))
            if flat in ("author", "user", "owner", "username", "email"):
                options += [mine.get("email"), mine.get("username")]
            value = next((x for x in options if x and str(x) not in theirs), None)
            if value is None:
                continue
            where, mark = scan.where(r, ("body", k)), "rp" + secrets.token_hex(4)
            text = next((t for t, x in r.body.items() if isinstance(x, str) and t != k
                         and not OWNER.match(t)), None)
            body = {k: value, **({text: mark} if text else {})}
            res = r.send(scan.client, b.get(scan.client), body=body)
            other = next((x for x, y in r.body.items() if x != k and re.search(r"_?id$", x, re.IGNORECASE)
                          and str(y).isdigit()), None)
            twice, sent = "", {}
            for step in range(1, 9) if other or r.kind == "json" else ():
                if res.status in range(200, 300):
                    break
                if res.status in (401, 403) and r.kind == "json" and not twice:
                    # the same name twice: what is checked and what is saved may be different ones
                    ours = next((x for x in [*seen_b.get(k.lower(), []), *seen_b.get(flat, []),
                                             *(seen_b.get(flat[0] + "id", []) if flat.endswith("id") else [])] if x), None)
                    if ours is None:
                        break
                    twice = f', "{k}": {json.dumps(value)}}}'
                    sent[k] = ours
                elif other:  # the pair may be saved already: try the next record
                    body[other] = int(r.body[other]) + step
                raw = json.dumps({**r.body, **body, **sent})
                res = scan.client.send(r.method, r.build()[1], b.get(scan.client), {
                    **r.headers, "Content-Type": "application/json"}, (raw[:-1] + twice).encode()) if twice \
                    else r.send(scan.client, b.get(scan.client), body=body)
            if res.status not in range(200, 300):
                continue
            scan.mark("owner-forge", where)
            places = [res]
            same = scan.surface.reqs.get(f"GET {r.path}")
            if same:
                places.append(same.send(scan.client, b.get(scan.client)))
            for got in places:
                if any(str(o.get(k)) == str(value) and (o.get(text) == mark if text else got is res)
                       for o in objects(got.json())):
                    scan.found("owner-forge", where, f"{b.name}(으)로 로그인한 채 `{k}`에 {a.name}의 값 "
                               f"`{value}`를 넣자 그대로 저장됐습니다."
                               + (f" 한 요청에 `{k}`를 두 번 적어 확인을 피했습니다." if twice else ""),
                               r.show(body=body, session=b.session) + (f"\n\n(본문: {raw[:-1]}{twice})" if twice else ""), hide(got.text))
                    break


def form_values(scan, r, session):
    """What the form of R holds when SESSION opens its page."""
    a = scan.client.send("GET", r.page, session)
    for f in Page(a.text).forms:
        if set(f["fields"]) >= set(r.body):
            return {k: v for k, (v, _) in f["fields"].items()}
    return {}


def form_idor(scan):
    """A form that carries the number of its record: does the server look at whose record it is?"""
    users = scan.users()
    if len(users) < 2:
        return
    a, b = users[:2]
    for r in scan.safe():
        if not r.writes or not r.body or not r.page or r.kind == "json" or r.files or LOGIN.search(r.path) \
                or REGISTER.search(r.path):
            continue
        hers, his = (form_values(scan, r, u.get(scan.client)) for u in (a, b))
        keys = [k for k in hers if his.get(k) and hers[k] != his[k] and not ONE_TIME.search(k)
                and re.search(r"(^|_|[a-z])(id|uid|no|key|user|username|login|owner|account)$", k, re.IGNORECASE)]
        text = next((k for k in hers if k not in keys and re.search(r"name|title|text|memo|desc|bio|about|address|comment|note",
                                                                    k, re.IGNORECASE)), None)
        if not keys or not text:
            continue
        where, mark = scan.where(r, ("body", keys[0])), "rp" + secrets.token_hex(4)
        scan.mark("idor-write", where)
        blank = {k: "" for k in hers if "pass" in k.lower() or "pwd" in k.lower()}
        body = {**his, **blank, **{k: hers[k] for k in keys}, text: mark}
        sent = clone(r, body)
        sent.renew = ()
        res = sent.send(scan.client, b.get(scan.client))
        if form_values(scan, r, a.get(scan.client)).get(text) != mark:
            continue
        scan.found("idor-write", where, f"{b.name}(으)로 로그인한 채 화면에 숨은 `{keys[0]}` 값을 {a.name}의 값 "
                   f"`{hers[keys[0]]}`(으)로 바꿔 보내자, {a.name}의 `{text}`이(가) 바뀌었습니다.",
                   sent.show(session=b.session), shown(res))
        back = clone(r, {**form_values(scan, r, a.get(scan.client)), **hers, **blank})
        back.renew = ()
        back.send(scan.client, a.get(scan.client))


# sending something to another person's account is what such a form is for
RECEIVER = re.compile(r"^(to|To|TO)(?![a-z])|(?i:^(dest|target|recip|receiv|payee|benef))")


def chosen_idor(scan, r):
    """A form where one of our own records is chosen from a list: does it also take the other user's?"""
    users = scan.users()
    if len(users) < 2 or not r.body or not r.page or r.kind != "form" or LOGIN.search(r.path):
        return
    a, b = users[:2]
    lists = [next((f["choices"] for f in Page(scan.client.send("GET", r.page, u.get(scan.client)).text).forms
                   if set(f["fields"]) >= set(r.body)), {}) for u in (a, b)]
    for k in lists[0]:
        his, hers = ([v for v in x.get(k, []) if IDLIKE.match(v)] for x in lists)
        other = next((v for v in his if v not in hers), None)
        if other is None or not hers or set(his) & set(hers) or RECEIVER.search(k):
            continue
        # the other lists must also hold what the sender owns, and not the same record twice
        rest = {n: v[-1] for n, v in lists[1].items() if n != k and v}
        where, told = scan.where(r, ("body", k)), []
        scan.mark("idor-write", where)
        nobody = "9" * len(other)
        for v in (hers[0], other, nobody, hers[0], other):
            res = r.send(scan.client, b.get(scan.client), body={**rest, k: v})
            told.append((res.status, norm(re.sub(r"<option.*?</option>", "", res.text, flags=re.DOTALL), v)))
        if told[0][0] < 400 and other in res.text and told[0] == told[1] == told[3] == told[4] != told[2]:
            scan.found("idor-write", where, f"{b.name}(으)로 로그인한 채 `{k}`에 {a.name}의 화면에만 나오는 값 `{other}`을(를) 넣자, "
                       f"자기 것(`{hers[0]}`)을 골랐을 때와 똑같이 처리됐습니다. 없는 값은 다르게 처리됩니다.",
                       r.show(body={**rest, k: other}, session=b.session), hide(cut(res.text, other)))
            return


def password_change(scan):
    """Change our own password while leaving out, or getting wrong, the current one."""
    a = (scan.users() or [None])[-1]
    old = re.compile(r"^(current|old|existing|now)", re.IGNORECASE)
    for r in list(scan.surface.reqs.values()):
        fields = r.body if r.writes else r.query
        cur = next((k for k in fields or {} if old.match(k)), None)
        new = [k for k in fields or {} if re.search(r"new|repeat|conf|again", k, re.IGNORECASE)]
        if not cur and (REGISTER.search(r.path) or not any("pass" in k.lower() or "pwd" in k.lower() for k in new)
                        or any(re.search(r"token|code|otp|mail", k, re.IGNORECASE) for k in fields)):
            continue  # signing up, or a reset with a code from a mail
        if a is None or not a.login.body or not new or not a.enter(scan.client)[0]:
            continue
        where = scan.where(r)
        field = next(k for k in a.login.body if "pass" in k.lower())
        for how in (" 없이", "를 틀리게 넣고") if cur else (" 확인 없이",):
            fresh = "Rp-new-" + secrets.token_hex(3)
            sent = {**({} if cur else fields), **dict.fromkeys(new, fresh)}
            if cur and how != " 없이":
                sent[cur] = "Rp-wrong-1"
            q = clone(r, sent) if r.writes else clone(r, {})
            if not r.writes:
                q.query, q.body = sent, None
            res = q.send(scan.client, a.get(scan.client))
            if res.status == 0:
                break
            scan.mark("password-change", where)
            if a.enter(scan.client, {field: fresh})[0]:
                a.login.body[field], a.at = fresh, 0
                scan.found("password-change", where, f"지금 비밀번호{how} 요청해도 비밀번호가 바뀌었고, "
                           "새 비밀번호로 로그인됐습니다.", q.show(session=a.session), shown(res))
                break


def mass_assignment(scan):
    """Sign up twice, with and without privilege fields, and compare what the target says."""
    reg = next((r for r in scan.surface.reqs.values() if r.method == "POST" and r.body
                and REGISTER.search(r.path) and any("pass" in k.lower() for k in r.body)), None)
    model = next(iter(scan.users()), None)
    if reg is None or model is None:
        scan.skip("mass-assignment", "가입 요청과 로그인 방법을 찾지 못함")
        return
    where = scan.where(reg)

    def make(extra):
        who, body = "rpm" + secrets.token_hex(4), {}
        source = model.setup[0].body if model.setup and model.setup[0].body else reg.body
        for k, v in source.items():
            low = k.lower()
            body[k] = (f"{who}@example.com" if "mail" in low else
                       who if re.search(r"user|name|login", low) else v)
        res = reg.send(scan.client, body={**body, **extra})
        login = clone(model.login, {k: body.get(k, v) for k, v in model.login.body.items()})
        from .engine import Account
        acc = Account(who, login, (), {}, model.token_path, model.header, model.prefix, model.storage)
        s, answer = acc.enter(scan.client)
        return body, [res, answer], s, who

    _, res0, plain, _ = make({})
    if plain is None:
        scan.skip("mass-assignment", "시험 계정을 만들지 못함")
        return
    scan.mark("mass-assignment", where)
    for field, value in PRIVILEGE.items():
        body, res, s, who = make({field: value})
        if s is None:
            continue
        views = res + [r.send(scan.client, s) for r in list(scan.surface.reqs.values())
                         if r.method == "GET" and not r.path_params]
        control = res0 + [r.send(scan.client, plain) for r in list(scan.surface.reqs.values())
                            if r.method == "GET" and not r.path_params]
        claims = jwt_claims(s)
        if claims.get(field) == value and jwt_claims(plain).get(field) != value:
            views[0].body = json.dumps({who: who, **claims}).encode()
            hit = views[0]
        else:
            hit = None
            for v, c in zip(views, control, strict=True):
                if any(o.get(field) == value and who in json.dumps(o) for o in objects(v.json())) and \
                        not any(o.get(field) == value and o.keys() for o in objects(c.json())
                                if any(str(x).startswith("rpm") for x in o.values())):
                    hit = v
                    break
        if hit:
            scan.found("mass-assignment", where,
                       f"가입 요청에 `\"{field}\": {json.dumps(value)}`를 더하자 새 계정의 `{field}` 값이 "
                       "그대로 저장됐습니다. 넣지 않은 계정은 그렇지 않았습니다.",
                       reg.show(body={**body, field: value}), hide(hit.text),
                       "medium" if field in ("verified", "plan") else "")
            return


def bypass(scan, r):
    """Requests the target refuses: does another spelling or a proxy header open them?"""
    if r.method != "GET":
        return
    base = r.send(scan.client)
    if base.status not in (401, 402, 403):
        return
    where = scan.where(r)
    scan.mark("access-bypass", where)
    _, path, _, _ = r.build()
    head, _, query = path.partition("?")
    q = f"?{query}" if query else ""
    tries = [("GET", head + x + q, {}) for x in ("/", "/.", "%20", "..;/", ".json", "//", "%2e")]
    tries += [("GET", "/" + head + q, {}), ("GET", head.upper() + q, {}), ("POST", path, {})]
    for h in ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "X-Originating-IP", "True-Client-IP"):
        tries.append(("GET", path, {h: "127.0.0.1"}))
    tries += [("GET", "/", {"X-Original-URL": path}), ("GET", "/", {"X-Rewrite-URL": path}),
              ("GET", path, {"X-Middleware-Subrequest": ":".join(["middleware"] * 5)}),
              ("GET", path, {"X-Middleware-Subrequest": ":".join(["src/middleware"] * 5)}),
              ("GET", path + ("&" if q else "?") + "admin=true&debug=true&role=admin&token=test", {})]
    front = scan.client.send("GET", "/")
    for method, target, h in tries:
        a = scan.client.send(method, target, None, h)
        if not a.ok or norm(a.text) in (norm(front.text), norm(scan.missing.text)) or len(a.body) < 3:
            continue
        if re.search(r"<input[^>]*type=[\"']?password", a.text, re.IGNORECASE):  # only another way to be asked to log in
            continue
        # the same trick on an address that does not exist must not give the same page
        fake = scan.client.send(method, target.replace(head, "/rp-nope-91"), None,
                                {k: v.replace(head, "/rp-nope-91") for k, v in h.items()})
        if fake.ok or a.kind != base.kind and "html" in a.kind:
            continue
        scan.found("access-bypass", where, f"그냥 요청하면 {base.status}로 막히지만 "
                   + (f"`{next(iter(h))}` 헤더를 붙이면" if h else f"`{method} {target}`으로 바꾸면")
                   + " 내용이 나왔습니다.", f"{method} {target}\n" + "\n".join(
                       f"{k}: {v}" for k, v in h.items()), shown(a))
        return


# -- tokens


def session_jwt(s):
    if not s:
        return None
    m = JWT.search(" ".join([*s.headers.values(), *s.cookies.values()]))
    return m.group(0) if m else None


def jwt_claims(s):
    t = session_jwt(s)
    try:
        data = json.loads(unb64(t.split(".")[1])) if t else {}
    except ValueError:
        return {}
    out = dict(data) if isinstance(data, dict) else {}
    for v in list(out.values()):
        if isinstance(v, dict):
            out = {**v, **out}
    return out


def with_token(s, old, new):
    return Session(s.name, {k: v.replace(old, new) for k, v in s.headers.items()},
                   {k: v.replace(old, new) for k, v in s.cookies.items()})


def guarded(scan, account):
    """A request that works logged in and is refused logged out."""
    for r in scan.surface.reqs.values():
        if r.method != "GET":
            continue
        mine, anon = r.send(scan.client, account.get(scan.client)), r.send(scan.client)
        if mine.ok and (not anon.ok or norm(mine.text) != norm(anon.text)) and mine.body != b"":
            bad = r.send(scan.client, account.get(scan.client))
            if norm(bad.text) == norm(mine.text):
                return r
    return None


def tokens(scan):
    a = next(iter(scan.users()), None)
    s = a.get(scan.client) if a else None
    jwt = session_jwt(s)
    if not jwt:
        for c in ("jwt-forge", "jwt-no-expiry"):
            scan.skip(c, "로그인 토큰이 JWT가 아님" if a else "로그인할 계정이 없음")
        return
    head, body, _ = jwt.split(".")
    claims = json.loads(unb64(body))
    alg = json.loads(unb64(head)).get("alg", "")
    scan.mark("jwt-no-expiry", a.login.key)
    if "exp" not in claims:
        scan.found("jwt-no-expiry", a.login.key, "발급된 토큰에 만료 시각(`exp`)이 없습니다.",
                   a.login.show(), json.dumps({k: "…" for k in claims}, ensure_ascii=False))
    where, key = a.login.key, weak_key(jwt)
    target = guarded(scan, a)
    if key is not None:
        scan.found("jwt-forge", where, f"토큰을 서명한 키가 흔한 단어 `{key}`입니다. 이 키로 아무 "
                   "사용자의 토큰이나 만들 수 있습니다.", a.login.show(), f"서명 방식: {alg}")
        return
    if target is None:
        scan.skip("jwt-forge", "로그인해야만 열리는 요청을 찾지 못함")
        return
    s = a.get(scan.client)
    jwt = session_jwt(s)
    good = target.send(scan.client, s)
    scan.mark("jwt-forge", where)
    for what, t in forgeries(jwt, public_keys(scan, jwt)):
        r = target.send(scan.client, with_token(s, jwt, t))
        if r.ok and norm(r.text) == norm(good.text):
            scan.found("jwt-forge", where, f"{what}으로도 `{target.key}` 요청이 정상 처리됐습니다.",
                       target.show() + f"\nAuthorization: Bearer {t[:60]}…", hide(r.text))
            return


# -- login


def login_checks(scan):
    login = next((r for r in scan.surface.reqs.values() if is_login(r)), None)
    a = next(iter(scan.users()), None)
    if a:
        login = a.login
    if login is None or not login.body:
        for c in ("user-enum", "login-limit", "logout", "session-fixation", "cookie-flags"):
            scan.skip(c, "로그인 기능을 찾지 못함")
        return
    where = login.key
    pw = next((k for k in login.body if "pass" in k.lower()), None)
    ident = next((k for k in login.body if k != pw and isinstance(login.body[k], str)), None)
    if a and pw and ident:
        nobody = "rpnobody" + secrets.token_hex(3)
        nobody += "@example.com" if "@" in login.body[ident] else ""
        bad = login.send(scan.client, body={pw: "Rp-wrong-1"})
        none = login.send(scan.client, body={pw: "Rp-wrong-1", ident: nobody})
        if 0 not in (bad.status, none.status):
            scan.mark("user-enum", where)
            x, y = norm(bad.text, login.body[ident]), norm(none.text, nobody)
            if (bad.status, x) != (none.status, y):
                again = login.send(scan.client, body={pw: "Rp-wrong-2"})
                if (again.status, norm(again.text, login.body[ident])) == (bad.status, x):
                    scan.found("user-enum", where, "있는 계정과 없는 계정의 로그인 실패 응답이 다릅니다.",
                               login.show(body={pw: "Rp-wrong-1", ident: nobody}),
                               f"있는 계정: HTTP {bad.status} {bad.text[:200]}\n"
                               f"없는 계정: HTTP {none.status} {none.text[:200]}")
        tries = 25
        answers = [login.send(scan.client, body={pw: f"Rp-guess-{i}"}) for i in range(tries)]
        good, _ = a.enter(scan.client)
        scan.mark("login-limit", where)
        if good and all(x.status not in (0, 429, 423) for x in answers) \
                and answers[-1].seconds < answers[0].seconds + 1:
            scan.found("login-limit", where, f"비밀번호를 {tries}번 연달아 틀린 직후에도 올바른 "
                       "비밀번호로 바로 로그인됐습니다. 늦춰지거나 막힌 응답이 없었습니다.",
                       login.show(body={pw: "Rp-guess-24"}), f"HTTP {answers[-1].status}")
    elif not a:
        for c in ("user-enum", "login-limit"):
            scan.skip(c, "로그인할 계정이 없음")
    sessions(scan, a, login)
    weak_password(scan, a)


def sessions(scan, a, login):
    if a is None:
        for c in ("logout", "session-fixation", "cookie-flags"):
            scan.skip(c, "로그인할 계정이 없음")
        return
    s, r = a.enter(scan.client)
    raw = r.all("set-cookie") if s else []
    named = [c for c in raw if re.search(r"sess|sid|token|auth|jwt|login", c.split("=")[0], re.IGNORECASE)]
    if not named:
        for c in ("cookie-flags", "session-fixation"):
            scan.skip(c, "로그인 쿠키를 쓰지 않음")
    for c in named:
        name = c.split("=")[0]
        where = f"쿠키 {name}"
        scan.mark("cookie-flags", where)
        low = c.lower()
        gone = [f for f, k in (("HttpOnly", "httponly"), ("SameSite", "samesite")) if k not in low]
        if "samesite=none" in low:
            gone.append("SameSite(값이 None)")
        if gone:
            scan.found("cookie-flags", where, f"`{name}` 쿠키에 {', '.join(gone)} 설정이 없습니다.",
                       login.show(), re.sub(r"=[^;]+", "=(가림)", c, count=1))
        first = scan.client.send("GET", "/")
        pre = next((x for x in first.all("set-cookie") if x.split("=")[0] == name), None)
        value = pre.split(";")[0].split("=", 1)[1] if pre else "rpfixed" + secrets.token_hex(8)
        scan.mark("session-fixation", where)
        fixed = login.send(scan.client, Session(cookies={name: value}))
        now = next((x for x in fixed.all("set-cookie") if x.split("=")[0] == name), None)
        if fixed.status < 400 and (now is None or now.split(";")[0].split("=", 1)[1] == value):
            g = guarded(scan, a)
            if g and g.send(scan.client, Session(cookies={name: value})).ok:
                scan.found("session-fixation", where, "로그인 전에 쓰던 세션 값이 로그인 뒤에도 그대로 "
                           "쓰였습니다.", login.show() + f"\nCookie: {name}=(미리 정한 값)")
    out = scan.surface.logout
    g = guarded(scan, a) if out else None
    if not out:
        scan.skip("logout", "로그아웃 요청을 찾지 못함")
    elif g is None:
        scan.skip("logout", "로그인해야만 열리는 요청을 찾지 못함")
    elif s:
        good = g.send(scan.client, s)
        left = scan.client.send(out[0], out[1], s)
        away = re.sub(r"[^/?=]+$", "rp-evil.example", out[1])
        to = scan.client.send(out[0], away).header("location") if away.count("/") > 1 or "=" in away else ""
        if re.match(r"(https?:)?//rp-evil\.example", to):
            scan.found("open-redirect", f"{out[0]} {out[1]}", f"로그아웃 주소의 끝을 바꾸자 응답이 `{to}`로 이동시켰습니다.",
                       f"{out[0]} {away}", f"Location: {to}")
        if left.status in range(200, 400) and good.ok:
            scan.mark("logout", f"{out[0]} {out[1]}")
            after = g.send(scan.client, s)
            if after.ok and norm(after.text) == norm(good.text):
                scan.found("logout", f"{out[0]} {out[1]}", "로그아웃한 뒤 예전 세션으로 "
                           f"`{g.key}`을 요청해도 같은 내용이 나왔습니다.",
                           f"{out[0]} {out[1]}\n이후 {g.key}", hide(after.text))


def weak_password(scan, a):
    reg = a.setup[0] if a and a.setup and a.setup[0].body else next(
        (r for r in scan.surface.reqs.values() if r.writes and r.body and REGISTER.search(r.path)
         and any("pass" in k.lower() for k in r.body)), None)
    if a is None or reg is None or "write" in scan.deny:
        scan.skip("weak-password", "가입 기능을 찾지 못함")
        return
    who = "rpw" + secrets.token_hex(4)
    body = {k: (f"{who}@example.com" if "mail" in k.lower() else "1" if re.search("pass|pwd|verify|confirm", k.lower()) else
                who if re.search(r"user|name|login", k.lower()) else v) for k, v in reg.body.items()}
    res = reg.send(scan.client, body=body)
    if res.status == 0:
        return
    scan.mark("weak-password", reg.key)
    login = clone(a.login, {k: body.get(k, "1" if "pass" in k.lower() else v)
                            for k, v in a.login.body.items()})
    from .engine import Account
    if Account(who, login, (), {}, a.token_path, a.header, a.prefix).enter(scan.client)[0]:
        scan.found("weak-password", reg.key, "비밀번호 `1`로 가입하고 로그인할 수 있었습니다.",
                   reg.show(body=body), shown(res))


def csrf(scan):
    a = next(iter(scan.users()), None)
    s = a.get(scan.client) if a else None
    if not s or s.headers or not s.cookies:
        scan.skip("csrf", "쿠키로 로그인하지 않음" if a else "로그인할 계정이 없음")
        return
    _, r0 = a.enter(scan.client)
    lax = [c for c in r0.all("set-cookie") if re.search(r"samesite=(lax|strict)", c, re.IGNORECASE)]
    for r in scan.safe():
        if r.method != "POST" or r.kind != "form" or LOGIN.search(r.path) or REGISTER.search(r.path):
            continue
        r = clone(r, r.body)
        r.headers = {}  # another site cannot send headers of its own
        normal = r.send(scan.client, a.get(scan.client), headers={"Origin": scan.client.base})
        if normal.status not in range(200, 400):
            continue
        anon = r.send(scan.client, headers={"Origin": scan.client.base})
        if norm(anon.text) == norm(normal.text) and anon.status == normal.status:
            continue
        if not r.body and norm(Req("GET", r.path, dict(r.path_params), dict(r.query)).send(
                scan.client, a.get(scan.client)).text) == norm(normal.text):
            continue  # a button that sends nothing and only shows the page
        where = scan.where(r)
        scan.mark("csrf", where)
        no_token = clone(r, {k: v for k, v in r.body.items()
                             if not re.search(r"csrf|xsrf|_token|authenticity", k, re.IGNORECASE)})
        no_token.renew = ()
        x = no_token.send(scan.client, a.get(scan.client), headers={"Origin": "https://rp-evil.example"})
        if x.status == normal.status and norm(x.text) == norm(normal.text) and not lax:
            scan.found("csrf", where, "다른 출처(`https://rp-evil.example`)에서 토큰 없이 보낸 요청도 "
                       "똑같이 처리됐고, 로그인 쿠키에 SameSite 설정이 없습니다.",
                       no_token.show(session=s) + "\nOrigin: https://rp-evil.example", shown(x))


AMOUNT = re.compile(r"qty|quantity|amount|price|count$|total|points?|balance|수량|금액", re.IGNORECASE)


def negative_form(scan, r):
    """The page after the form says the same for a negative number as for a positive one."""
    me = scan.me()
    for k, v in (r.body or {}).items():
        if not AMOUNT.search(k) or not re.fullmatch(r"\d+(\.\d+)?", str(v)):
            continue
        n, told = str(secrets.randbelow(80) + 11), []
        where = scan.where(r, ("body", k))
        for value in (n, "-" + n, "rptest", n, "-" + n):
            a = r.send(scan.client, me, body={k: value})
            text = re.sub(r"<input[^>]*>", "", a.text)
            told.append((a.status, value in text, norm(text, value)))
        if told[0][0] >= 400 or not told[0][1]:
            continue
        scan.mark("negative-number", where)
        if told[0] == told[1] == told[3] == told[4] != told[2]:
            scan.found("negative-number", where, f"`{k}`에 `-{n}`을 넣은 요청이 `{n}`을 넣었을 때와 똑같이 처리됐습니다. "
                       "숫자가 아닌 값은 다르게 처리됩니다.", r.show(body={k: "-" + n}, session=me), cut(a.text, "-" + n))


def negative(scan, r):
    if r.writes and r.kind == "form":
        return negative_form(scan, r)
    if not r.writes or r.kind != "json":
        return
    me = scan.me()
    for k, v in (r.body or {}).items():
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not re.search(
                r"qty|quantity|amount|price|count|total|points?|balance|수량|금액", k, re.IGNORECASE):
            continue
        ok = r.send(scan.client, me)
        if not ok.ok:
            continue
        where = scan.where(r, ("body", k))
        scan.mark("negative-number", where)
        n = -secrets.randbelow(900) - 100
        a = r.send(scan.client, me, body={k: n})
        if a.ok and any(x == n for _, x in walk(a.json())):
            scan.found("negative-number", where, f"`{k}`에 `{n}`을 넣은 요청이 받아들여졌고 응답에 그 "
                       "값이 저장됐습니다.", r.show(body={k: n}, session=me), cut(a.text, str(n)))


def read_only(scan):
    from . import fromcode, nested, relations  # they import this module

    scan.log("접근 권한")
    reqs = list(scan.surface.reqs.values())
    known = {r.key for r in reqs}
    extra = [Req("GET", p, source="guess") for p in ADMIN_PATHS if f"GET {p}" not in known]
    scan.pool(exposure, reqs + extra)
    scan.pool(admin, reqs + extra)
    scan.pool(bypass, reqs + extra)
    fromcode.unguarded(scan)
    idor_read(scan)
    linked_idor(scan)
    nested.run(scan)
    relations.run(scan)
    scan.log("로그인과 세션")
    tokens(scan)
    login_checks(scan)
    csrf(scan)


def sign_up_form(scan):
    """A sign-up form that also takes what its page does not show. The new account is then shown pages others are not."""
    reg = next((r for r in scan.surface.reqs.values() if r.kind == "form" and r.method == "POST" and r.body
                and sum("pass" in k.lower() for k in r.body) in (1, 2) and (REGISTER.search(r.path) or REGISTER.search(r.page or ""))
                and not any("old" in k.lower() or "current" in k.lower() for k in r.body)), None)
    if reg is None or scan.has("mass-assignment", scan.where(reg)):
        return
    boxes = [k for k in reg.body if not ONE_TIME.search(k)]
    # new_user_name: the fields of the same kind start with new_user_ or new_; user[name]: user[...]
    box = next((k for k in boxes if re.search(r"(?i)(name|login)\]?$", k)), "")
    around = [box.rpartition("[")[0] + "[{}]"] if box.endswith("]") else [
        box[:m.start(1)] + "{}" for m in (re.search(r"(?i)(name|login)$", box), re.search(r"(?i)(user_?(name|login))$", box)) if m] or ["{}"]
    pages = [p for p in scan.surface.pages if "#" not in p][:6]

    def make(extra):
        who = "rpm" + secrets.token_hex(4)
        body = {}
        for k, v in reg.body.items():
            low = k.lower()
            body[k] = f"{who}@example.com" if "mail" in low else who if re.search(r"name|login", low) else v
        s, fresh = reg.renewed(scan.client, None)
        q = clone(reg, {**body, **extra, **fresh})
        q.renew = ()
        res = q.send(scan.client, s)
        set_cookies(s, res)
        seen = {}
        for page in dict.fromkeys(["/", reg.path.split("?")[0], *pages]):
            a = scan.client.send("GET", page, s)
            for to in read_page(Surface(), scan.client.base, page, a.text) if a.ok and "html" in a.kind else ():
                u = to.split("#")[0]
                if not re.search(r"[0-9a-f]{8}|\d{4}", u):
                    seen.setdefault(u, page)
        return s, seen, q, res

    plain, usual, _, first = make({})
    if first.status >= 400:
        return
    where = scan.where(reg)
    scan.mark("mass-assignment", where)
    again = make({})[1]
    if set(again) != set(usual):
        usual = {**usual, **again}
    flags = [(shape.format(n), v) for shape in dict.fromkeys(around) for n, v in (("is_admin", "1"), ("admin", "1"), ("isAdmin", "1"), ("role", "admin"),
                                                ("is_staff", "1"), ("is_superuser", "1"))]
    for name, value in flags:
        s, seen, q, _ = make({name: value})
        for to in [u for u in seen if u not in usual and not DANGER.search(u)][:8]:
            mine, theirs = scan.client.send("GET", to, s), scan.client.send("GET", to, plain)
            if mine.ok and (not theirs.ok or norm(mine.text) != norm(theirs.text)):
                scan.found("mass-assignment", f"{reg.key} [body:{name}]", f"가입 요청에 화면에 없는 값 `{name}={value}`를 더하자 새 계정에 "
                           f"다른 계정은 보지 못하는 메뉴 `{to}`가 생겼고, 그 화면이 열렸습니다. 이 값 없이 가입한 계정으로는 열리지 않습니다.",
                           q.show(), hide(mine.text))
                return


def writing(scan):
    mass_assignment(scan)
    sign_up_form(scan)
    scan.pool(negative, scan.safe())
    scan.pool(anon_write, scan.safe(), 1)
    owner_forge(scan)
    form_idor(scan)
    scan.pool(chosen_idor, scan.safe(), 1)
    password_change(scan)
    idor_write(scan)
