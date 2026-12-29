"""Read API calls out of the page's own scripts, and guess the bodies other requests take.

Scripts are read as text, never run here. Minified code keeps what matters: the method, the
pieces of the address, and the names of the fields that are sent.
"""

import functools
import re

from .client import Req
from .surface import DANGER, PNG, changes_password, guess

CALL = re.compile(r"\.(get|post|put|patch|request|ajax)\(|\b(?:fetch|axios)\(")
NAME = re.compile(r"[A-Za-z_$][\w$]*")
SERVER_SET = re.compile(r"^(_?id|created_?(at|on)?|updated_?(at|on)?|deleted_?(at|on)?|__v|modified)$", re.IGNORECASE)
REQUIRED = [re.compile(p, re.IGNORECASE) for p in (
    r"[\"'`]?(\w+)[\"'`]? (?:field )?(?:is|are) (?:a )?required", r"(\w+) cannot be (?:null|blank|empty)",
    r"(?:missing|required)(?: \w+){0,4}:? [\"'`](\w+)[\"'`]", r"parameter &?quot;?[\"'`]?(\w+)",
    r"\"loc\":\s?\[\"body\",\s?\"(\w+)\"\],\s?\"msg\":\s?\"(?:field required|Field required)")]


WORDS = r"((?:[\"'`]?[\w-]+[\"'`]?(?:,\s*(?:or )?|\s+or\s+|\s*\|\s*)?){2,20})"
ALLOWED = [re.compile(p, re.IGNORECASE) for p in (
    r"[\"'`]?(\w+)[\"'`]? must be one of(?: the following(?: values)?)?:?\s*[\[(]?" + WORDS,
    r"\"loc\":\s?\[\"body\",\s?\"(\w+)\"\][^{}]{0,80}Input should be " + WORDS)]


def allowed(text):
    """{field: values} from an error message that says which values a field takes."""
    text = text.replace("\\\"", '"')
    out = {}
    for m in re.finditer(r'"enumValues":\[([^\]]+)\][^{}]*?"path":"(\w+)', text):  # Mongoose
        out[m.group(2)] = re.findall(r'"([^"]+)"', m.group(1))
    for p in ALLOWED:
        for m in p.finditer(text):
            words = [w for w in re.findall(r"[\w-]+", m.group(2)) if w.lower() not in ("or", "and")]
            if len(words) > 1:
                out.setdefault(m.group(1), words)
    return out


def _string(text, i):
    """The literal that starts at I: (parts, end). Parts are str, or ("expr", source)."""
    q, j, parts, buf = text[i], i + 1, [], ""
    while j < len(text):
        c = text[j]
        if c == "\\":
            buf += text[j + 1:j + 2]
            j += 2
        elif c == q:
            return [*parts, buf], j + 1
        elif q == "`" and text.startswith("${", j):
            end = _close(text, j + 1)
            parts += [buf, ("expr", text[j + 2:end - 1])]
            buf, j = "", end
        else:
            buf += c
            j += 1
    return parts, j


def _close(text, i):
    """The position after the bracket that closes the one at I."""
    depth, j, end = 0, i, min(len(text), i + 6000)
    while j < end:
        c = text[j]
        if c in "\"'`":
            j = _string(text, j)[1]
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return end


def _split(text, sep=","):
    """Split at SEP outside brackets and strings."""
    out, start, j = [], 0, 0
    while j < len(text):
        c = text[j]
        if c in "\"'`":
            j = _string(text, j)[1]
        elif c in "([{":
            j = _close(text, j)
        elif c == sep:
            out.append(text[start:j])
            start = j = j + 1
        else:
            j += 1
    return [x.strip() for x in [*out, text[start:]]]


def _assigned(name, text, at):
    """The last value given to NAME before AT, as source."""
    best = None
    for m in re.finditer(rf"(?<![\w$.]){re.escape(name)}\s?=(?!=)", text[max(0, at - 5000):at]):
        best = max(0, at - 5000) + m.end()
    if best is None:
        return None
    stop = re.compile(r"[;\n]")
    j = best
    while j < len(text) and j < best + 600 and not stop.match(text, j):
        c = text[j]
        if c in "\"'`":
            j = _string(text, j)[1]
        elif c in "([{":
            j = _close(text, j)
        elif c in ",)}":
            break
        else:
            j += 1
    return text[best:j].strip()


@functools.lru_cache(4096)
def _constant(part, text):
    """The text behind BASE or URLS.LOGIN, if the script gives it once and for all. As a literal."""
    name = part.rsplit(".", 1)[-1]
    if "." in part:
        found = set(re.findall(rf"[{{,]\s*[\"']?{re.escape(name)}[\"']?\s?:\s?([\"'`])([^\"'`\n]*/[^\"'`\n]*)\1", text))
    else:
        found = set(re.findall(rf"(?:[,;{{]|\b(?:var|let|const)\s)\s*{re.escape(name)}\s?=\s?([\"'`])"
                               r"([^\"'`\n]*/[^\"'`\n]*)\1", text))
    found = {v for _, v in found if re.fullmatch(r"[\w{}<>:$./?=&-]+", v)}
    return f'"{found.pop()}"' if len(found) == 1 else None


def joined(expr):
    """"".concat(a, "/x?id=").concat(b), as older tools write a template string: a + "/x?id=" + b"""
    if expr[:1] not in ("'", '"', "`"):
        return expr
    end = _string(expr, 0)[1]
    parts = [expr[:end]]
    while expr.startswith(".concat(", end):
        stop = _close(expr, end + 7)
        parts += _split(expr[end + 8:stop - 1])
        end = stop
    return " + ".join(p for p in parts if p not in ('""', "''")) + expr[end:] if len(parts) > 1 else expr


def bases(text):
    """The addresses that stand in front of every call: axios.create({baseURL: `${host}/api/v1`})"""
    out = set()
    for m in re.finditer(r"\bbaseURL\s*:\s*(?=[\"'`])", text):
        end = _string(text, m.end())[1]
        while text.startswith(".concat(", end):
            end = _close(text, end + 7)
        got = address(text[m.end():end], text, m.start()) or ""
        path = re.sub(r"^(https?://[^/]+|\{[^}]*\})", "", got).rstrip("/")
        if re.fullmatch(r"(/[\w.-]+){1,4}", path):
            out.add(path)
    return out


def address(expr, text, at, depth=0):
    """The address EXPR builds, with {name} where a value goes. None if it is not one."""
    out, expr = "", joined(expr.strip())
    for part in _split(expr, "+"):
        # URLS.CAR.replace("<carId>", id): the placeholder says it all
        part = re.sub(r"(\.replace\([^()]*\))+$", "", part)
        if part[:1] in ("'", '"', "`"):
            parts, end = _string(part, 0)
            if part[end:].strip():
                return None
            for p in parts:
                if isinstance(p, str):
                    out += p
                else:
                    sub = address(p[1], text, at, depth + 1) if depth < 5 else None
                    out += sub if sub is not None else "{" + _label(p[1]) + "}"
            continue
        name = part.rsplit(".", 1)[-1] if re.fullmatch(r"(this|\w+)\.[\w$]+", part) else part
        value = _assigned(name, text, at) if NAME.fullmatch(name) and depth < 5 else None
        sub = address(value, text, at, depth + 1) if value and len(value) < 300 else None
        if sub is None and depth < 5 and re.fullmatch(r"[\w$]+(\.[\w$]+)?", part) and (
                fixed := _constant(part, text)):
            sub = address(fixed, text, at, depth + 1)
        if sub is not None:
            out += sub
        elif out:
            out += "{" + _label(part) + "}"
        elif not re.search(r"(?i)host|base|server|url|origin|prefix|api", part) \
                and (depth or not re.fullmatch(r"\w{1,2}", part)):
            return None
    return out


def _label(expr):
    names = [n for n in NAME.findall(expr) if n not in ("this", "encodeURIComponent", "String")]
    return names[-1] if names else "value"


class Form(dict):
    """The fields of a form that may carry files."""


FILE = re.compile(r"file|image|photo|picture|avatar|video|attach|upload", re.IGNORECASE)


def fields(expr, text, at, depth=0):
    """Names in the object EXPR stands for, {} for an empty one, None if it is not known."""
    expr = re.sub(r"^JSON\.stringify\((.*)\)$", r"\1", expr.strip(), flags=re.DOTALL)
    if expr.startswith("{"):
        out = {}
        for item in _split(expr[1:_close(expr, 0) - 1]):
            m = re.match(r"[\"']?([A-Za-z_$][\w$-]*)[\"']?\s*(?::(.*))?$", item, re.DOTALL)
            if m:
                literal = (m.group(2) or "").strip()
                if "+" in literal and (path := address(literal, text, at)) and re.fullmatch(r"/\w[\w./-]+", path):
                    out[m.group(1)] = "{base}" + path  # an address of the target itself
                    continue
                out[m.group(1)] = (int(literal) if re.fullmatch(r"\d{1,9}", literal)
                                   else literal in ("true", "!0")
                                   if literal in ("true", "false", "!0", "!1") else guess(m.group(1)))
        return out
    if NAME.fullmatch(expr) and depth < 3:
        value = _assigned(expr, text, at)
        if value and value.startswith("{"):
            return fields(value, text, at, depth + 1)
        if value and value.startswith("new FormData"):
            near = text[max(0, at - 1500):at]
            sent = re.findall(rf"(?<![\w$.]){re.escape(expr)}\.append\([\"'](\w+)[\"']", near)
            return Form({n: guess(n) for n in sent}) if sent else None
    return None


def passed(arg, text, at):
    """ARG is a parameter of a small wrapper such as save(e): look at what callers hand it."""
    if not NAME.fullmatch(arg):
        return None
    wrap = None
    for m in re.finditer(r"([\w$]{3,})\s?\(([\w$,\s]*)\)\s?\{", text[max(0, at - 400):at]):
        if arg in [x.strip() for x in m.group(2).split(",")]:
            wrap = m
    if wrap is None:
        return None
    index = [x.strip() for x in wrap.group(2).split(",")].index(arg)
    sites = [m for m in re.finditer(rf"\.{re.escape(wrap.group(1))}\(", text)][:30]
    found = []
    for m in sites:
        args = _split(text[m.end():_close(text, m.end() - 1) - 1])
        if index >= len(args):
            continue
        a = args[index]
        got = fields(a, text, m.start())
        if got is None and re.fullmatch(r"this\.[\w$]+", a):  # this.user.email = ...
            near = text[max(0, m.start() - 3000):m.start()]
            got = {n: guess(n) for n in re.findall(re.escape(a) + r"\.(\w+)\s?=(?!=)", near)}
        if got:
            found.append(got)
    # many callers means a common name such as save(): their fields would only be noise
    return {k: v for f in found for k, v in f.items()} if 0 < len(found) <= 3 else None


def _request(method, url, body, query):
    if re.match(r"(https?:)?//", url):  # another site
        return None
    path, _, tail = url.partition("?")
    path = re.sub(r"/{2,}", "/", re.sub(r"<(\w+)>", r"{\1}", path))
    if re.match(r"\w[\w-]*/[\w{]", path):  # "api/users", seen from the top of the site
        path = "/" + path
    if not re.fullmatch(r"/[\w{}./@:-]*", path) or path.count("{") > 4 or path in ("", "/") \
            or path.startswith("/{"):
        return None
    params, last, segs = {}, "item", []
    for seg in path.split("/"):
        m = re.fullmatch(r"\{([^}]+)\}", seg)
        if m:  # minified names say nothing: call it after the collection
            name = m.group(1) if len(m.group(1)) > 2 and m.group(1).lower() != "value" else f"{last}_id"
            while name in params:
                name += "_2"
            params[name] = guess(name)
            segs.append("{" + name + "}")
        elif "{" in seg:
            return None
        else:
            segs.append(seg)
            last = re.sub(r"\W", "_", seg) or last
    q = {m: guess(m) for m in re.findall(r"(?:^|&)([\w-]+)=", tail)}
    q.update(query or {})
    r = Req(method, "/".join(segs), params, q, body, "json" if method != "GET" else "", "script")
    if method != "GET" and r.body is None:
        r.body = {}
    if isinstance(body, Form) and method != "GET":
        r.kind, r.files = "multipart", {k: ("rp.png", "image/png", PNG) for k in body if FILE.search(k)}
        r.body = {k: v for k, v in body.items() if k not in r.files}
    return r


def calls(text):
    """Every request the script TEXT can send."""
    out = {}
    for m in CALL.finditer(text):
        at = m.start()
        args = _split(text[m.end():_close(text, m.end() - 1) - 1])
        if not args or not args[0]:
            continue
        method, body, query = (m.group(1) or "get").upper(), None, None
        options = next((a for a in args if a.startswith("{") and re.search(r"\b(method|url)\s*:", a)), "")
        first = args[0]
        # jQuery sends what a form would send, unless it is told to pack it
        form = m.group(1) == "ajax" or m.group(1) == "post" and re.search(r"(\$|jQuery)$", text[max(0, at - 8):at])
        if options:
            given = re.search(r"\b(?:method|type)\s*:\s*[\"'`](\w+)", options)
            method = given.group(1).upper() if given else "GET"
            pairs = {k.strip(" \"'"): v for k, _, v in
                     (x.partition(":") for x in _split(options[1:-1]))}
            first = pairs.get("url", first)
            sent = pairs.get("body") or pairs.get("data")
            body = fields(sent, text, at) if sent else None
        elif method in ("POST", "PUT", "PATCH") and len(args) > 1:
            body = fields(args[1], text, at) or passed(args[1], text, at)
        elif method == "GET" and len(args) > 1 and (p := re.search(r"\bparams\s*:\s*(\{)", args[1])):
            query = fields(args[1][p.start(1):], text, at)
        if method not in ("GET", "POST", "PUT", "PATCH"):
            continue
        url = address(first, text, at)
        if url and "+" in first and re.fullmatch(r"[A-Za-z][\w-]*(/[\w{}./-]*)?", url):  # settings.base + "check"
            url = "/" + url
        r = _request(method, url, body, query) if url else None
        if r and form and r.kind == "json" and r.body and "JSON.stringify" not in options + "".join(args[1:]):
            r.kind = "form"
        if r and not DANGER.search(r.path):
            out.setdefault(r.key, r)
    for r in wrapped(text):
        out.setdefault(r.key, r)
    return list(out.values())


WRAPPED = re.compile(r"""(?<![\w$.])([\w$]{1,30})\(\s*(["'`]/(?:api|rest|v\d+)/)""")


def wrapped(text):
    """send("/api/x", {id: 1}): a function of the program's own. What it is given to send makes it a POST."""
    seen = {}
    for m in WRAPPED.finditer(text):
        if m.group(1) not in ("fetch", "axios", "function", "if", "return") and len(seen) < 3000:
            args = _split(text[m.end(1) + 1:_close(text, m.end(1)) - 1])
            seen.setdefault(m.group(1), []).append((args, m.start()))
    out = []
    for uses in seen.values():
        # one function sends all of them the same way
        if sum(len(a) > 1 and a[1].startswith("{") for a, _ in uses) * 5 < len(uses):
            continue
        for args, at in uses:
            url = address(args[0], text, at)
            r = _request("POST", url, fields(args[1], text, at) if len(args) > 1 else None, None) if url else None
            if r and not DANGER.search(r.path):
                out.append(r)
    return out


# -- bodies nobody told us about


def rows(data):
    """The list of records in an answer: [...], {"data": [...]}, {"items": [...]}."""
    if isinstance(data, dict):
        data = next((v for v in data.values() if isinstance(v, list) and v and isinstance(v[0], dict)),
                    None)
    return data if isinstance(data, list) and data and isinstance(data[0], dict) else []


def writable(row):
    return {k: v for k, v in row.items() if not SERVER_SET.match(k) and not isinstance(v, (dict, list))}


def infer(client, surface, session, writes):
    """Find requests that no page shows, from the shape of the answers."""
    added = collections(client, surface, session, writes)
    if writes:
        keep_values(client, surface, session)
        for r in list(surface.reqs.values()):
            if r.writes and r.kind == "json" and not changes_password(r):
                required(client, surface, session, r)
        added += collections(client, surface, session, writes)  # empty lists may hold our records now
        for r in list(surface.reqs.values()):  # the lists now hold what these requests have saved
            if r.method == "GET" and not r.path_params:
                surface.learn(r.send(client, session).json())
        surface.fill_paths()
        added += updates(client, surface, session)
    return added


def collections(client, surface, session, writes):
    """A collection that lists records usually takes one too: try the shapes it shows."""
    added = 0
    for r in list(surface.reqs.values()):
        if r.method != "GET" or r.path_params:
            continue
        found = rows(r.send(client, session).json())
        if not found:
            continue
        row, base = found[0], r.path.rstrip("/")
        key = next((k for k in ("id", "_id", "uuid") if k in row), None)
        name = re.sub(r"\W", "_", base.rsplit("/", 1)[-1]) + "_id"
        items = [x for x in surface.reqs.values() if re.fullmatch(re.escape(base) + r"/\{\w+\}", x.path)]
        path = items[0].path if items else f"{base}/{{{name}}}"
        params = {re.search(r"\{(\w+)\}$", path).group(1): row.get(key)} if key else {}
        for x in items:
            x.path_params.update(params)
        tries = [Req("GET", path, params, source="inferred")] if key else []
        if writes:
            body = writable(row)
            tries += [Req("POST", r.path, {}, {}, body, "json", "inferred")]
            tries += [Req("PUT", path, params, {}, body, "json", "inferred")] if key else []
        for t in tries:
            bare = t.key.rstrip("/")
            known = surface.reqs.get(bare) or surface.reqs.get(bare + "/")
            if known:
                if known.body is not None and t.body and known.source != "request":
                    known.body.update(t.body)  # real values beat guessed ones
                continue
            # does it exist? an empty body is refused but not "not found"
            a = t.send(client, session) if t.method == "GET" else client.send(
                t.method, t.build()[1], session, {"Content-Type": "application/json"}, b"{}")
            if a.status in (0, 404, 405, 501) or a.status >= 500 and "Unexpected path" in a.text:
                continue
            if surface.add(t) is not False:
                added += 1
    return added


def updates(client, surface, session):
    """Ask each record's address whether it can be changed too: pages do not use everything."""
    added = 0
    for r in list(surface.reqs.values()):
        if r.method != "GET" or not re.search(r"\{\w+\}/?$", r.path):
            continue
        data = r.send(client, session).json()
        if not isinstance(data, dict):
            continue
        row = next((v for v in data.values() if isinstance(v, dict) and len(v) > 2), data)
        allow = client.send("OPTIONS", r.build()[1], session).header("allow").upper()
        for method in ("PUT", "PATCH"):
            if method in allow and f"{method} {r.path}" not in surface.reqs:
                added += surface.add(Req(method, r.path, dict(r.path_params), {}, writable(row), "json",
                                         "inferred")) is not False
                break
    return added


def keep_values(client, surface, session):
    """Fill update requests with what the record holds now, so sending them changes nothing."""
    for r in list(surface.reqs.values()):
        read = surface.reqs.get(f"GET {r.path}")
        if r.method not in ("PUT", "PATCH") or not r.path_params or not r.body or read is None \
                or read.path_params != r.path_params:
            continue
        data = read.send(client, session).json()
        if isinstance(data, dict):
            inner = [v for v in data.values() if isinstance(v, dict)]
            for obj in (*inner, data):
                r.body.update({k: obj[k] for k in r.body if isinstance(obj.get(k), (str, int, float))})


def required(client, surface, session, r):
    """Ask the target which fields it misses and which values it takes."""
    for _ in range(4):
        a = r.send(client, session)
        if a.ok and r.method == "POST":  # what we just made has an id of its own
            surface.learn(a.json(), 0, r.path.rstrip("/").rsplit("/", 1)[-1])
        wrong = {k: v for k, v in allowed(a.text[:4000]).items() if k in r.body and r.body[k] not in v}
        if wrong:  # some say it with a 200
            r.body.update({k: v[-1] for k, v in wrong.items()})
            continue
        if a.status not in (400, 409, 422, 500):
            return
        names = [m for p in REQUIRED for m in p.findall(a.text[:4000])]
        new = [n for n in dict.fromkeys(names) if n not in r.body and len(n) > 1
               and n.lower() not in ("field", "this", "it", "value", "body", "undefined", "authorization")]
        if not new:
            return
        for n in new[:8]:
            seen = surface.values.get(n.lower())
            r.body[n] = seen[0] if seen else guess(n)
