"""Find what the target offers: API documents, pages, forms, calls the pages make, and hints
read from the source code."""

import json
import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, urljoin, urlsplit

from .client import Req

OPENAPI = ("/openapi.json", "/swagger.json", "/api/openapi.json", "/api/swagger.json",
           "/v2/api-docs", "/v3/api-docs", "/api-docs/swagger.json", "/api/v1/openapi.json",
           "/api-docs/openapi.json", "/api-docs", "/v1/api-docs", "/swagger/v1/swagger.json", "/swagger/doc.json",
           "/api/v1/swagger.json", "/api/v1/docs.json", "/api/docs.json", "/api/docs/openapi.json", "/docs/openapi.json",
           "/api/v2/openapi.json", "/api/v3/openapi.json", "/api/swagger/v1/swagger.json", "/api/schema/?format=json",
           "/api/api-docs", "/api/v3/api-docs", "/api/doc.json", "/api/swagger/doc.json")
# pages that show such a document name its address
SHOWS_API = ("/docs", "/api/docs", "/swagger-ui.html", "/swagger-ui/index.html", "/swagger/index.html", "/swagger", "/api/swagger",
             "/redoc", "/api/v1/docs", "/apidocs", "/api")
DANGER = re.compile(r"logout|log-out|sign-?out|delete|remove|destroy|shutdown|restart|reset|drop|"
                    r"createdb|eras|purge|disable|cancel|terminate|unsubscribe|deactivate|uninstall|"
                    r"(enforce|force|require)[-_]?(ssl|https)|/(system|server|app|kernel)/(exit|quit|halt|stop|power-?off|reboot)(?![a-z])|"
                    # switching on a second step of the login locks our own accounts out
                    r"(2fa|mfa|t?otp|two[-_]?factor)[-_/]?(app|e?mail|sms|set-?up|enable|activate|google|authenticator)|"
                    r"(enable|set-?up|activate)[-_/]?(2fa|mfa|t?otp|two[-_]?factor)|"
                    r"로그아웃|삭제|탈퇴|초기화", re.IGNORECASE)
# a form that takes away what is there: also as a choice in a list, or only on the page that asks "are you sure?"
WIPES = r"(?<![a-z])(delete|remove|destroy|eras|purge|truncate|deactivat|disabl|unset|revoke|suspend|wipe)|(?<![a-z])drop(?![a-z])|삭제|탈퇴"
ORDERS = r"action|(^|_)(method|op|operation|do|cmd|command|task|mode)$"
LOGOUT = re.compile(r"log-?out|sign-?out", re.IGNORECASE)
IDLIKE = re.compile(r"^(\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24}|c[a-z0-9]{24}|\d+(\.\d+){1,3})$", re.IGNORECASE)
NOISE = re.compile(r"^/(socket\.io|_stcore|sockjs|@vite|__webpack|_next/webpack)")  # plumbing
ANTI_FORGERY = re.compile(r"csrf|xsrf|authenticity|nonce|__requestverification", re.IGNORECASE)
ONE_TIME = re.compile(r"csrf|xsrf|token|authenticity|nonce|__requestverification", re.IGNORECASE)
# sent by the page to everyone, and some programs answer only to those
PUBLIC_KEY = re.compile(r"apikey|x-api-key|x-client-id|x-requested-with", re.IGNORECASE)
STATIC = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|avif|webp|mp4)$", re.IGNORECASE)


MOMENT = re.compile(r"^(created|updated|modified|deleted|done|expires|expired|started|finished)$|_(at|time)$|[a-z](At|Time)$")


def _sample(name, schema):
    if schema.get("example") is not None:
        return schema["example"]
    if schema.get("default") is not None:
        return schema["default"]
    if schema.get("enum"):
        return schema["enum"][0]
    kind = schema.get("type")
    if kind in ("integer", "number"):
        return 1
    if kind == "boolean":
        return False
    if kind == "array":
        return []
    if kind == "object":
        return {}
    if schema.get("format") == "date-time" or MOMENT.search(name):
        return "2024-01-01T00:00:00Z"
    return guess(name)


def guess(name, kind=""):
    n = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).lower()
    if kind == "email" or "mail" in n:
        return "rp@example.com"
    if kind == "password" or "pass" in n:
        return "Rp-test-1234"
    if kind == "number" or re.search(r"(^|_)(id|page|limit|count|qty|quantity|amount|price|age)$|page_?(size|num|no|number|index)$|^per_?page$|^pn?$", n):
        return 1
    if kind in ("date", "datetime-local") or re.search(r"(^|_)(date|day|birthday|dob|since|until)$|^date_", n):
        return "2024-01-01T00:00" if kind == "datetime-local" else "2024-01-01"
    if kind == "url" or re.search(r"url|link|webhook|callback|endpoint|(^|_)api$", n):
        return "http://example.com/"
    if kind == "tel" or re.search(r"(^|_)(phone|tel|telephone|mobile|cell)(_?(no|num|number))?$", n):
        return "01012345678"
    if re.search(r"(^|_)(zip|postal|postcode)(_?code)?$", n):
        return "12345"
    if n in ("offset", "skip"):
        return 0
    return FILLED


def changes_password(r):
    """Requests that would lock us out of our own account if they were attacked at random."""
    names = [k.lower() for k in ({**(r.body or {}), **r.query})]
    if re.search(r"log-?in|sign-?in|regist|sign-?up", r.path, re.IGNORECASE):
        return False
    boxes = [n for n in names if "pass" in n or "pwd" in n]
    if len(boxes) > 1 and any(re.search(r"new|conf|repeat|again", n) for n in boxes) \
            and not any(re.search(r"mail|user|name|phone", n) for n in names):
        return True  # a new password typed twice, and nobody's name: it is about the account in use
    return bool(re.search(r"passw|pwd", r.path, re.IGNORECASE) and any(
        re.search(r"new|pass|pwd", n) for n in names)) or (
        any(n.startswith("new") for n in names) and any(re.match("current|old", n) for n in names))


FILE_AT = re.compile(r"/?(?:[\w@.-]+/)+[\w@.-]+\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|pdf|txt|json|zip|mp4)", re.IGNORECASE)
PNG = bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c63"
                    "f8cfc0f01f0005000201a5f645400000000049454e44ae426082")
FILLED = "rptest"  # what we type when nothing better is known


def merge(new, old):
    """OLD wins, unless it is only our own filler, or empty where the page offers something to choose."""
    offered = {k for k, v in new.items() if v not in ("", FILLED, guess(k))}
    return {**new, **{k: v for k, v in old.items() if k not in new or v != FILLED and (v != "" or k not in offered)}}


ROUTE = re.compile(r"page|p|act(ion)?|do|view|mod(ule)?|option|controller|route|r|load|content|site|section|screen|file",
                   re.IGNORECASE)

# one program for all, and two words that say what it does: ?controller=User&action=create, ?c=user&a=create
CHOOSERS = (("controller", "action"), ("c", "a"), ("module", "action"), ("mod", "act"), ("m", "a"), ("ctrl", "act"), ("option", "task"))


def chosen(query):
    """The two names in QUERY that choose the program, or ()."""
    return next((pair for pair in CHOOSERS if all(re.fullmatch(r"[A-Za-z][\w-]{1,60}", str(query.get(k, "")))
                                                  and query[k] != FILLED for k in pair)), ())


# what leads to the end of a purchase or an application; the nearest to the end first
AHEAD = tuple(re.compile(x, re.IGNORECASE) for x in (
    r"place.{0,8}order|confirm.{0,12}(order|payment|booking)|complete|finish|pay\b|pay now|주문하기|결제|신청 ?완료|제출",
    r"\bnext\b|proceed|continue|\bstep\b|check ?out|다음|계속|진행",
    r"(ship|deliver|bill|send) to|use this|this address|confirm|submit|apply|확인|신청|선택",
    r"add to (cart|bag|basket)|buy|book now|reserve|enroll|장바구니|담기|구매|예약",
    r"\b(cart|basket|bag)\b|장바구니"))
BACK = re.compile(r"back|prev|continue shopping|keep shopping|cancel|empty|clear|edit|이전|취소|쇼핑 계속", re.IGNORECASE)


class Surface:
    def __init__(self):
        self.reqs, self.families = {}, {}
        self.steps = {}  # requests that take others in front of them: slow to send, so they are attacked by themselves
        self.pages = []  # paths the browser can open
        self.notes = []
        self.routes = {}  # address -> the value in it that chooses the page
        self.inline = set()  # scripts written inside the pages
        self.menus = {}  # (method, address, field) -> (page, other values, choices) of forms that only choose
        self.shared = {}  # the names in a form -> requests of all forms with the same names
        self.slashed = set()  # addresses the server sends on to the same address with a slash at the end
        self.assets = set()  # scripts, images and other files the pages load
        self.logout = None  # (method, path)
        self.fields = {}  # names of input boxes on the pages
        self.typed = {}  # script we typed into a page -> (where, how to repeat it)
        self.ran = []  # (where, how to repeat it, screenshot) of scripts that ran at once
        self.values = {}  # field name -> values seen in responses
        self.files = set()  # addresses of files that answers name
        self.bases = set()  # what the page's own scripts put in front of their addresses

    def find_routes(self, links):
        """index.php?page=login.php, index.php?page=blog.php ...: one address, but every value is another page."""
        many = {}
        for link in links:
            u = urlsplit(link)
            for k, v in parse_qsl(u.query):
                if ROUTE.fullmatch(k) and re.fullmatch(r"[A-Za-z][\w./-]{1,60}", v):
                    many.setdefault((u.path or "/", k), set()).add(v)
        for (path, name), values in many.items():
            if len(values) > 3:
                self.routes.setdefault(path, name)

    def route(self, path):
        """The part of PATH that says which page it is, for programs that have one address for all."""
        u = urlsplit(path)
        query = dict(parse_qsl(u.query))
        if pair := chosen(query):
            return "?" + "&".join(f"{k}={query[k]}" for k in pair)
        name = self.routes.get(u.path or "/")
        value = query.get(name) if name else None
        return f"?{name}={quote(value, safe='/')}" if value else ""

    def add(self, r):
        if wipes(r):
            return
        name, pair = self.routes.get(r.path), chosen(r.query) if "?" not in r.path else ()
        if pair:
            r.path += "?" + "&".join(f"{k}={r.query[k]}" for k in pair)
            r.query = {k: v for k, v in r.query.items() if k not in pair}
        elif name and r.query.get(name) and r.query[name] != FILLED:
            value = r.query[name]
            if r.method == "GET":  # the choice of the page is an input too, once
                self.reqs.setdefault(r.key, Req("GET", r.path, source=r.source)).query.setdefault(name, value)
            r.query = {k: v for k, v in r.query.items() if k != name}
            r.path += f"?{name}={quote(value, safe='/')}"
        if LOGOUT.search(r.path) and not r.path_params:
            self.logout = self.logout or (r.method, r.path)
        if NOISE.search(r.path) or DANGER.search(r.path) or r.method == "DELETE" or STATIC.search(r.path):
            return
        twin = f"{r.method} {r.path[:-1] if r.path.endswith('/') else r.path + '/'}"
        if r.path != "/" and twin in self.reqs:  # /x and /x/ are one address; keep the seen one
            if r.source in ("script", "code"):
                return
            if self.reqs[twin].source in ("script", "code"):
                del self.reqs[twin]
        if r.kind in ("form", "multipart") and not r.renew:  # sent by a page we have not read
            r.renew = tuple(k for k, v in (r.body or {}).items() if ANTI_FORGERY.search(k) and len(str(v)) > 7)
        old = self.reqs.get(r.key)
        if old is None:
            if r.source == "page" and r.path_params and not r.query and not r.body and not r.files:
                # /svg/map/png/{id}: a page whose links add to its own address has no end
                kind = (r.method, r.path.split("/")[1], tuple(r.path_params))
                self.families[kind] = self.families.get(kind, 0) + 1
                if self.families[kind] > 15:
                    return
            self.reqs[r.key] = r
            return
        if r.source == "request" and old.source in ("script", "code"):  # seen in use beats read in code
            old.query, old.body = {**old.query, **r.query}, {**(old.body or {}), **r.body} if r.body else old.body
            old.source = r.source
        if r.packed and not old.packed:  # the page packs what is typed in its form before sending it
            old.body, old.packed, old.renew = {}, r.packed, ()
        elif old.packed and not r.packed:
            return
        old.renew, old.page = old.renew or r.renew, old.page or r.page
        old.query = merge(r.query, old.query)
        old.files, old.xml = {**r.files, **old.files}, old.xml or r.xml
        old.headers = {**r.headers, **old.headers}
        old.path_params = {**r.path_params, **old.path_params}
        if r.body is not None:
            old.body = merge(r.body, old.body or {})
            old.kind = old.kind or r.kind

    def put(self, r):
        """A request from the scope file: its values replace what was guessed."""
        u = urlsplit(r.path)
        r.path, r.query = u.path, dict(parse_qsl(u.query, keep_blank_values=True))
        self.reqs[r.key] = r

    def add_url(self, method, url, body=None, kind="", source="page", page="", headers=None,
                files=None, xml="", renew=(), packed=()):
        u = urlsplit(url)
        path, params = template(u.path or "/")
        self.add(Req(method, path, params, dict(parse_qsl(u.query, keep_blank_values=True)),
                     body, kind, source, page, renew, headers or {}, files or {}, xml=xml, packed=packed))

    def learn(self, data, depth=0, under=""):
        """Remember values by field name, to fill path parameters with ones that exist. UNDER is the
        field that holds DATA: the "id" inside "orders" is an order_id too."""
        if depth > 5:
            return
        if isinstance(data, list):
            for x in data[:20]:
                self.learn(x, depth + 1, under)
        elif isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, str) and len(self.files) < 500 and FILE_AT.fullmatch(v):
                    self.files.add("/" + v.lstrip("/"))
                if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v):
                    seen = self.values.setdefault(k.lower(), [])
                    if v not in seen and len(seen) < 30:
                        seen.append(v)
                    if under and k.lower() in ("id", "_id", "uuid"):
                        named = self.values.setdefault(re.sub(r"s$", "", under.lower()) + "_id", [])
                        if v not in named and len(named) < 30:
                            named.append(v)
                else:
                    self.learn(v, depth + 1, str(k))

    def drop_shared(self):
        """A menu or search box printed on every page and sent to that page is one input, not hundreds. Left
        in, it would also travel with the page's own form and trigger the menu instead."""
        n = 0
        everywhere = {x for (_, names), keys in self.shared.items() for x in names
                      if len(keys) > max(4, len(self.pages) * 0.4)}
        for (method, names), keys in self.shared.items():
            keys = sorted(k for k in keys if k in self.reqs)
            if len(keys) <= max(4, len(self.pages) * 0.4):  # several login pages may have the same form
                continue
            boxes = {k: (self.reqs[k].query if method == "GET" else self.reqs[k].body or {}) for k in keys}
            # one of them stays, and it must be one that has no other form to disturb
            alone = next((k for k in keys if set(boxes[k]) <= everywhere), None)
            for key in keys:
                if key == alone:
                    continue
                r, box = self.reqs[key], boxes[key]
                for name in names:
                    box.pop(name, None)
                if method != "GET" and not box and not r.files:
                    del self.reqs[key]
                n += 1
        return n

    def fill_bodies(self):
        """productId, BasketId and the like: values the target has shown us instead of our guess."""
        for r in self.reqs.values():
            for k, v in (r.body or {}).items():
                flat = k.lower().replace("_", "")
                if v == FILLED and self.values.get(k.lower()):  # the target knows a field of this name
                    r.body[k] = self.values[k.lower()][0]
                    continue
                if not flat.endswith("id") or flat == "id" or v not in (1, "1", FILLED, "", None):
                    continue
                known = self.values.get(k.lower()) or self.values.get(flat) or self.values.get(flat[0] + "id")
                if known:
                    r.body[k] = known[0]

    def twins(self):
        """/v1/login and /v2/login, or step1 and step2, usually take the same values."""
        shape = lambda r: re.sub(r"\d+", "0", r.path)
        known, paths = {}, {}
        for r in self.reqs.values():
            if (r.query or r.body or r.xml or r.files) and re.search(r"\d", r.path) and r.source != "script":
                known.setdefault((r.method, shape(r)), r)
            paths.setdefault(shape(r), set()).add(r.path)
        for (method, form), like in known.items():
            for path in sorted(paths[form])[:40]:
                there = self.reqs.get(f"{method} {path}")
                if there and there.points() and there.source != "script":
                    continue  # it has inputs of its own
                if path == like.path or set(re.findall(r"\{\w+\}", path)) != set(like.path_params):
                    continue
                self.add(Req(method, path, dict(like.path_params), dict(like.query),
                             dict(like.body) if like.body is not None else None, like.kind, "twin",
                             headers=dict(like.headers), files=dict(like.files), xml=like.xml))

    def fill_paths(self):
        for r in self.reqs.values():
            for name in r.path_params:
                known = [v for n in also_called(name, r.path) for v in self.values.get(n, [])]
                if known and r.path_params[name] not in known:
                    r.path_params[name] = known[0]

    def rebase(self, client, session):
        """axios.create({baseURL: "/api/v1"}): the calls in the scripts leave out what stands in front of all of them."""
        n = 0
        ask = lambda method, path: client.send(method, path, session, {"Content-Type": "application/json"},
                                               None if method == "GET" else b"{}", 3)
        for r in [x for x in self.reqs.values() if x.source == "script"] if self.bases else []:
            for base in sorted(self.bases):
                if r.path.startswith(base + "/") or f"{r.method} {base}{r.path}" in self.reqs:
                    continue
                new = Req(r.method, base + r.path, dict(r.path_params), dict(r.query),
                          dict(r.body) if r.body is not None else None, r.kind, "script", headers=dict(r.headers), files=dict(r.files))
                (there, none), (plain, nothing) = ((ask(r.method, x.build()[1]), ask(r.method, re.sub(
                    r"[^/?]+(?=\?|$)", "rpnone", x.build()[1], count=1))) for x in (new, r))
                same = lambda a, b: (a.status, a.text[:200]) == (b.status, b.text[:200])
                if there.status in (0, 404, 405, 501) or same(there, none) and there.status != 401:
                    continue
                if same(plain, nothing) or plain.status in (404, 405):
                    self.reqs.pop(r.key, None)
                self.add(new)
                n += 1
                break
        return n

    def older(self, client, session):
        """Versions of the API that no page uses any more are often still there, without later fixes."""
        n = 0
        for r in list(self.reqs.values()):
            m = re.search(r"/v([2-9])(?=[/.])", r.path)
            for v in range(int(m.group(1)) - 1, 0, -1) if m else ():
                old = Req(r.method, r.path[:m.start(1)] + str(v) + r.path[m.end(1):], dict(r.path_params),
                          dict(r.query), dict(r.body) if r.body is not None else None, r.kind, "twin",
                          headers=dict(r.headers), files=dict(r.files), xml=r.xml)
                # without its values it changes nothing, but shows whether it is there
                path = old.build()[1]
                there, not_there = (client.send(r.method, p, session, {"Content-Type": "application/json"},
                                                None if r.method == "GET" else b"{}", 3)
                                    for p in (path, re.sub(r"[^/?]+(?=\?|$)", "rpnone", path, count=1)))
                if old.key in self.reqs or there.status in (0, 404, 405, 501) \
                        or (there.status, there.text[:80]) == (not_there.status, not_there.text[:80]):
                    continue
                self.add(old)
                n += 1
        return n


def also_called(name, path):
    """Names under which answers may show the value of {NAME}: vehicle/{carId} is a vehicle_id."""
    n = name.lower()
    before = path.split("{" + name + "}")[0].rstrip("/").rsplit("/", 1)[-1].lower()
    out = [n, n.replace("_", "")]
    if n.endswith("id"):
        for b in (re.sub(r"_?id$", "", n), before, re.sub(r"s$", "", before)):
            out += [f"{b}_id", f"{b}id", f"{b}_uuid"] if b else []
    out += [w.lower() for w in re.findall(r"[A-Z]{2,}$|[A-Z][a-z]+$", name) if w.lower() != "id"]
    return list(dict.fromkeys(out))


DRAWS = re.compile(r"\.(inner|outer)HTML\b|document\.write|insertAdjacentHTML")


def drawing(html):
    """The scripts written into a page that put text on it as HTML."""
    return "".join(x for x in re.findall(r"(?is)<script\b[^>]*>(.*?)</script>", html) if DRAWS.search(x))


def wipes(r):
    """Does this request say in one of its fields that something is to be deleted?"""
    return any(isinstance(v, str) and re.search(ORDERS, k, re.IGNORECASE) and re.search(WIPES, v, re.IGNORECASE)
               for k, v in {**r.query, **(r.body or {})}.items())


NUMBERED = re.compile(r"(\d{1,9})\.(txt|pdf|csv|json|xml|epub|mobi|docx?|xlsx?|zip)", re.IGNORECASE)


CODED = re.compile(r"(?=.*\d)(?=.*[a-z])(?=.*[A-Z])[\w-]{22,}")  # /share/bV9kQ2x1c3RlclRva2Vu


def template(path):
    """/orders/17 -> /orders/{orders_id}, {"orders_id": "17"}"""
    out, params, last = [], {}, "item"
    for seg in path.split("/"):
        if IDLIKE.match(seg) or CODED.fullmatch(seg):
            name = f"{last}_id"
            params[name] = seg
            out.append("{" + name + "}")
        elif m := NUMBERED.fullmatch(seg):  # /export/17.pdf
            name = f"{last}_id"
            params[name] = m.group(1)
            out.append("{" + name + "}." + m.group(2))
        else:
            out.append(seg)
            last = re.sub(r"\W", "_", seg) or last
    return "/".join(out), params


# -- API documents ------------------------------------------------------------------------


def _deref(spec, node, depth=0):
    if not isinstance(node, dict) or depth > 8:
        return {}
    ref = node.get("$ref", "")
    if ref.startswith("#/"):
        cur = spec
        for part in ref[2:].split("/"):
            cur = cur.get(part, {}) if isinstance(cur, dict) else {}
        return _deref(spec, cur, depth + 1)
    if node.get("allOf"):
        props = {}
        for sub in node["allOf"]:
            props.update(_deref(spec, sub, depth + 1).get("properties", {}))
        return {"type": "object", "properties": props}
    for key in ("anyOf", "oneOf"):
        for sub in node.get(key) or []:
            sub = _deref(spec, sub, depth + 1)
            if sub.get("type") != "null":
                return sub
    return node


def from_openapi(spec, surface):
    base = spec.get("basePath") or ""
    servers = spec.get("servers") or []
    if servers and str(servers[0].get("url", "")).strip():
        base = urlsplit(servers[0]["url"]).path.rstrip("/")
    n = 0
    for path, ops in (spec.get("paths") or {}).items():
        if not isinstance(ops, dict):
            continue
        for method, op in ops.items():
            if method not in ("get", "post", "put", "patch") or not isinstance(op, dict):
                continue
            r = Req(method.upper(), base.rstrip("/") + path, source="openapi")
            for p in [*ops.get("parameters", []), *op.get("parameters", [])]:
                p = _deref(spec, p)
                schema = _deref(spec, p.get("schema", p))
                value = p.get("example", _sample(p.get("name", ""), schema))
                if p.get("in") == "path":
                    r.path_params[p["name"]] = value
                elif p.get("in") == "query":
                    r.query[p["name"]] = value
                elif p.get("in") == "body":
                    r.kind = "json"
                    r.body = {k: _sample(k, _deref(spec, v))
                              for k, v in schema.get("properties", {}).items()}
                elif p.get("in") == "formData":
                    r.kind = "form"
                    r.body = {**(r.body or {}), p["name"]: value}
            content = _deref(spec, op.get("requestBody", {})).get("content", {})
            for ctype, kind in (("application/json", "json"), ("multipart/form-data", "multipart"),
                                ("application/x-www-form-urlencoded", "form")):
                if ctype in content:
                    schema = _deref(spec, content[ctype].get("schema", {}))
                    r.kind = kind
                    r.body = {}
                    for k, v in schema.get("properties", {}).items():
                        v = _deref(spec, v)
                        item = _deref(spec, v.get("items", {})) if v.get("type") == "array" else v
                        if kind == "multipart" and item.get("format") == "binary":
                            r.files[k] = ("rp.png", "image/png", PNG)
                        else:
                            r.body[k] = _sample(k, v)
                    break
            for name in re.findall(r"\{([^}]+)\}", r.path):
                r.path_params.setdefault(name, guess(name))
            surface.add(r)
            n += 1
    return n


def described(client, session):
    """Addresses of API documents that the pages made to show them name."""
    out = []
    for page in SHOWS_API:
        a = client.send("GET", page, session)
        if a.status in range(300, 400) and a.header("location"):
            page = urlsplit(urljoin(page, a.header("location"))).path
            a = client.send("GET", page, session)
        if not a.ok or "html" not in a.kind:
            continue
        scripts = re.findall(r"""src=["']([^"']*(?:initializer|init|index)[^"']*\.js)["']""", a.text)[:3]
        for text in [a.text, *(client.send("GET", urlsplit(urljoin(page, s)).path, session).text for s in scripts)]:
            for to in re.findall(r"""(?:url|spec-url|specUrl|data-url)["']?\s*[:=]\s*["']([^"'\s]{3,200})["']""", text):
                u = urlsplit(urljoin(page, to))
                if not to.startswith(("http:", "https:", "//")) and not STATIC.search(u.path):
                    out.append(u.path + (f"?{u.query}" if u.query else ""))
    return [p for p in dict.fromkeys(out) if p not in OPENAPI][:6]


def find_openapi(client, surface, session=None):
    def every():
        yield from OPENAPI
        yield from described(client, session)

    for path in every():
        # a large program writes it when it is first asked for
        spec = client.send("GET", path, session, timeout=45).json()
        if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
            n = from_openapi(spec, surface)
            surface.notes.append(f"API 문서 {path}에서 요청 {n}개")
            return


# -- HTML ---------------------------------------------------------------------------------


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.form, self.boxes = [], [], None, []
        self.select, self.jumps = None, []  # the open <select>; choices that are addresses themselves
        try:
            self.feed(text)
        except (AssertionError, ValueError):
            pass

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "iframe", "frame", "area"):
            self.links.append(a.get("href") or a.get("src") or "")
        elif tag == "form":
            self.form = {"action": a.get("action") or "", "method": (a.get("method") or "get").upper(),
                         "multipart": "multipart" in (a.get("enctype") or ""), "fields": {},
                         "files": [], "choices": {}}
            self.forms.append(self.form)
        if tag in ("input", "textarea", "select"):
            self.boxes += [a[k] for k in ("name", "id") if re.fullmatch(r"[A-Za-z_][\w-]{0,30}", a.get(k) or "")]
        if tag in ("input", "textarea", "select", "button") and self.form is not None:
            name, kind = a.get("name"), (a.get("type") or "").lower()
            if name and kind == "file":
                self.form["files"].append(name)
            elif name:
                if tag == "select":
                    self.select = self.form["choices"].setdefault(name, [])
                if kind == "radio" and name in self.form["fields"] and "checked" not in a:
                    return  # the first of a group, or the one already chosen
                self.form["fields"][name] = (a.get("value") or guess(name, kind), kind)
        elif tag == "option":
            value = a.get("value") or ""
            if self.select is not None and value:
                self.select.append(value)
                if self.form and ("selected" in a or len(self.select) == 1):
                    name = next(k for k, v in self.form["choices"].items() if v is self.select)
                    self.form["fields"][name] = (value, "select")
            if re.match(r"(/|\./|https?://)[\w./-]|[\w/-]+\.(php|html?|jspx?|aspx?|do)\b", value):
                self.jumps.append(value)

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None
        if tag in ("select", "form"):
            self.select = None


# a script that asks for an address whose last value it adds itself: open("GET", "find.php?name=" + x)
ASKED = re.compile(r"""(?:\bopen\(\s*["']GET["']\s*,|\b(?:get|getJSON|fetch|load)\()\s*["']([^"'\s<>]+\?[^"'\s<>]*=)["']\s*\+""",
                   re.IGNORECASE)


def one_time(form):
    """Hidden fields that hold a new value on every page view."""
    return tuple(k for k, (v, kind) in form["fields"].items()
                 if kind == "hidden" and ONE_TIME.search(k) and len(v) > 7)


def whose_role(names):
    """Fields that say whose role a form changes. A made-up number there is often our own account, which then loses
    its rights for the rest of the scan."""
    if not any(re.search(r"(?i)(^|[_\[])(role|permission|access_level|privilege)s?(_id)?\]?$", k) for k in names):
        return []
    return [k for k in names if re.search(r"(?i)(user|member|account|person)_?id\]?$", k)]


def read_page(surface, base, path, text):
    """Add a page's links and forms. Returns same-origin paths to visit next."""
    page, nxt = Page(text), []
    for f in page.forms:
        for k in whose_role(f["fields"]):
            if f["fields"][k] == (guess(k), "hidden"):  # the page had left it empty
                f["fields"][k] = ("", "hidden")
    for to in ASKED.findall(text):
        if (url := urljoin(base + path, to)).startswith(base + "/") and not DANGER.search(url):
            u = urlsplit(url)
            surface.add(Req("GET", *template(u.path or "/"), {k: v or guess(k) for k, v in parse_qsl(
                u.query, keep_blank_values=True)}, source="page", page=path))
    surface.fields.update(dict.fromkeys(page.boxes))
    surface.inline.update(x for x in re.findall(r"<script[^>]*>(.*?)</script>", text, re.DOTALL | re.IGNORECASE)
                          if 40 < len(x) < 100_000)
    surface.find_routes([urljoin(base + path, x)[len(base):] for x in page.links + page.jumps
                         if urljoin(base + path, x).startswith(base + "/")])
    for href in page.links + page.jumps:
        url = urljoin(base + path, href)
        if url.startswith(base + "/") and LOGOUT.search(url):
            surface.logout = surface.logout or ("GET", url[len(base):])
        if url.startswith(base + "/") and not DANGER.search(url):
            u = urlsplit(url)
            if STATIC.search(u.path) or NOISE.search(u.path):
                continue
            surface.add_url("GET", url)
            nxt.append(u.path + (f"?{u.query}" if u.query else "")
                       + (f"#{u.fragment}" if u.fragment.startswith(("/", "!")) else ""))
    for f in page.forms:
        url = urljoin(base + path, f["action"] or path)
        if not url.startswith(base + "/"):
            continue
        values = {k: v[0] for k, v in f["fields"].items()}
        for name, choices in f["choices"].items():
            # nothing to type, only something to choose: it may be a menu
            if len(set(choices)) > 3 and name not in ("lang", "language", "locale") and all(v[1] in ("select", "submit", "hidden", "") for v in f["fields"].values()):
                surface.menus.setdefault((f["method"], url[len(base):], name), (path, values, list(dict.fromkeys(choices))))
        if values and not f["files"]:
            tpl, _ = template(urlsplit(url).path or "/")
            surface.shared.setdefault((f["method"], tuple(sorted(values))), set()).add(f'{f["method"]} {tpl}')
        if f["method"] == "POST":
            surface.add_url("POST", url, values, "multipart" if f["multipart"] else "form", page=path,
                            renew=one_time(f),
                            files={k: ("rp.png", "image/png", PNG) for k in f["files"]} if f["multipart"] else {})
        else:
            u = urlsplit(url)
            tpl, params = template(u.path or "/")
            surface.add(Req("GET", tpl, params, {**dict(parse_qsl(u.query)), **values},
                            source="page", page=path))
    return nxt


def from_browser_request(surface, base, method, url, post, ctype, headers=None):
    """A call the page itself made (fetch or XHR)."""
    if not url.startswith(base + "/"):
        return
    body, kind, packed = None, "", ()
    if post and "json" in (ctype or ""):
        try:
            body, kind = json.loads(post), "json"
        except ValueError:
            return
        if not isinstance(body, dict):
            return
        text = body.get("query")
        if isinstance(text, str) and re.match(r"\s*(query|mutation|\{)", text):  # GraphQL
            name = re.search(r"\{\s*(?:\w+\s*:\s*)?(\w+)", text)
            if name and isinstance(body.get("variables"), dict):
                return surface.add(Req(method, urlsplit(url).path, {}, {}, dict(body["variables"]), "json", "request",
                                       gql=text.strip(), field=name.group(1)))
            return
    elif post and "urlencoded" in (ctype or ""):
        body, kind = dict(parse_qsl(post, keep_blank_values=True)), "form"
        body, packed = unpack(body)
    elif post and "xml" in (ctype or "") and "<" in post:
        return surface.add_url(method, url, source="request", xml=post)
    elif post:
        return
    keys = {k.title(): v for k, v in (headers or {}).items() if PUBLIC_KEY.fullmatch(k)}
    surface.add_url(method, url, body, kind, source="request", headers=keys, packed=packed)


def unpack(body):
    """A form field that holds a JSON object is taken apart: (body, names of those fields)"""
    out, packed = {}, []
    for k, v in body.items():
        try:
            inside = json.loads(v) if v.lstrip().startswith("{") else None
        except ValueError:
            inside = None
        if isinstance(inside, dict) and inside:
            packed.append(k)
            out.update({f"{k}.{x}": y for x, y in inside.items()})
        else:
            out[k] = v
    return out, tuple(packed)


def from_script(surface, text):
    """API addresses and screen names written in the page's own scripts."""
    for path in sorted(set(re.findall(
            r"""["'`](/(?:api|rest|v\d+)/[\w/-]{1,60})(?:[?"'`]|\$\{)""", text))):
        surface.add(Req("GET", path.rstrip("/"), source="script"))
    for path in sorted(set(re.findall(r"""["'`]((?:api|rest)/[\w-]+/[\w/-]{2,60})[?"'`]""", text))):  # without the slash
        surface.add(Req("GET", "/" + path.rstrip("/"), source="script"))
    return [p for p in dict.fromkeys(re.findall(r"""\bpath:\s?["']([a-z][\w/-]{1,40})["']""", text))
            if not DANGER.search(p)][:40]
