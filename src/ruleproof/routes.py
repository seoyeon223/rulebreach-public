"""Read which addresses a program answers, and which values each of them takes, from its source code.

Text patterns for the common web frameworks, no execution. What is read here is only tried by the scan, never
reported, so a wrong guess costs one request.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

VERBS = "get|post|put|patch|delete|all|any|options|head"
Q = r"[\"'`]"
JS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
SINK = re.compile(
    r"\b(fetch|axios|got|needle|urllib|requests\.\w+|httpx|curl_\w+|file_get_contents|Guzzle\w*|http\.Get|urlopen)\b|"
    r"\b(exec|execSync|spawn|popen|system|shell_exec|passthru|proc_open|subprocess|eval|Function|unserialize|pickle|yaml\.load)\s*\(|"
    r"\b(redirect|sendFile|send_file|readFile\w*|createReadStream|readfile|fopen|include|require|include_once|require_once|"
    r"FileResponse|move_uploaded_file|extractall)\s*\(|"
    r"\b(raw|query|execute|whereRaw|orderByRaw|selectRaw|extra|literal)\s*\(|render_template_string|header\(\s*[\"']Location",
    re.IGNORECASE)
QUERY = re.compile(
    rf"(?:query_params|request\.args|request\.GET|searchParams|\$_GET|\$_REQUEST|->query|[Rr]equest\.QueryString)\s*"
    rf"(?:(?:->|\.)get\w*\(\s*|\.has\(\s*|\[)\s*{Q}([\w.-]{{1,40}}){Q}|"
    r"\b(?:req|request|ctx|c)\.query\.(\w+)|c\.req\.query\(\s*[\"'](\w+)[\"']|"
    r"@(?:Query|QueryParam|RequestParam|Query\w*)\(\s*(?:value\s*=\s*)?[\"'](\w+)[\"']|\bparams\[:(\w+)\]")
BODY = re.compile(
    rf"(?:request\.form|request\.POST|request\.data|request\.json|\$_POST|->request|payload|body|data|json|form)\s*"
    rf"(?:(?:->|\.)get\w*\(\s*|\[)\s*{Q}([\w.-]{{1,40}}){Q}|"
    r"\b(?:req|request|ctx\.request|ctx|c)\.body\.(\w+)|"
    rf"\$(?:request|this->request|req)->(?:input|get|post|string|boolean|integer|validated|getParam)\(\s*{Q}([\w.-]{{1,40}}){Q}")
SPLIT = re.compile(r"(?:const|let|var)\s*\{([^{}]{1,600})\}\s*=\s*(?:await\s+)?(?:\w+\.)?(?:req|request|ctx|ctx\.request)\.(query|body)\b")


@dataclass
class Route:
    method: str
    path: str
    query: dict = field(default_factory=dict)
    body: dict = field(default_factory=dict)
    kind: str = "json"
    sink: bool = False
    named: bool = False  # the handler's own code was found
    values: dict = field(default_factory=dict)  # name -> a text the code compares it with

    def take(self, code: str) -> None:
        for m in QUERY.finditer(code):
            self.query[next(g for g in m.groups() if g)] = 1
        for m in BODY.finditer(code):
            name = next(g for g in m.groups() if g)
            (self.query if self.method == "GET" else self.body)[name] = 1
        for m in SPLIT.finditer(code):
            into = self.query if m.group(2) == "query" else self.body
            for part in m.group(1).split(","):
                name = re.match(r"\s*(\w+)", part)
                if name and name.group(1):
                    into[name.group(1)] = 1
        if re.search(r"request\.form\b|request\.POST\b|\$_POST\b|\$_REQUEST\b", code):
            self.kind = "form"
        for name in [*self.query, *self.body]:
            m = name not in self.values and re.search(
                rf"\b{re.escape(name)}\b[\"'\])]{{0,3}}\s*(?:===?|!==?|\bin\b)\s*[\[(]?\s*[\"']([\w./:-]{{1,40}})[\"']", code)
            if m:
                self.values[name] = m.group(1)
        self.sink = self.sink or bool(SINK.search(code))


def template(path: str) -> str:
    """One way to write a changing part: {name}"""
    path = re.sub(r"\(\?P<(\w+)>(?:[^()]|\([^()]*\))*\)", r"{\1}", path)  # Django's regular expressions
    path = re.sub(r"<(?:\w+(?:\([^)]*\))?:)?(\w+)>", r"{\1}", path)  # Flask, Django
    path = re.sub(r"\{(\w+)[?:][^{}]*\}|\{(\w+)\?\}", lambda m: "{" + (m.group(1) or m.group(2)) + "}", path)
    path = re.sub(r"\$\{(?:\w+\.)*(\w+)\}", r"{\1}", path)
    path = re.sub(r":(\w+)(\([^)]*\))?[?*+]?", r"{\1}", path)  # Express, Rails, gin
    path = re.sub(r"\[(?:\.\.\.)?(\w+)\]", r"{\1}", path)  # Next.js
    return re.sub(r"[\^$]|\\(?=[./-])|\(\?:|\)\?", "", path)


def join(*parts: str) -> str:
    return "/" + "/".join(p.strip("/") for p in parts if p and p.strip("/")) + (
        "/" if parts[-1].endswith("/") and parts[-1].strip("/") else "")


def usable(path: str) -> bool:
    return bool(re.fullmatch(r"/[\w./{}@~%+-]*", path)) and len(path) < 160 and ".." not in path


def block(text: str, at: int, limit: int = 60_000) -> int:
    """Where the { or ( at or after AT closes."""
    depth = 0
    for i in range(at, min(len(text), at + limit)):
        if text[i] in "{(":
            depth += 1
        elif text[i] in "})":
            depth -= 1
            if depth <= 0:
                return i
    return min(len(text), at + limit)


class Code:
    """All files of one program."""

    def __init__(self, texts: dict[str, str]) -> None:
        self.texts = texts
        self.mounts: dict[str, list[tuple[str, str]]] = defaultdict(list)  # file -> (prefix, file that mounts it)
        self.routes: dict[tuple[str, str], Route] = {}
        self.defs: dict[str, list[tuple[str, int]]] = defaultdict(list)
        self.stems: dict[str, list[str]] = defaultdict(list)
        for f, text in texts.items():
            p = PurePosixPath(f)
            self.stems[p.parent.name if p.stem in ("index", "__init__", "mod") else p.stem].append(f)
            for m in re.finditer(r"(?:\bdef|\bclass|\bfunction)\s+(\w+)|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\(|function|\w+\s*=>)|"
                                 r"^\s{2,}(?:async\s+)?(\w+)\s*\([^)\n]*\)\s*\{", text, re.MULTILINE):
                self.defs[next(g for g in m.groups() if g)].append((f, m.start()))

    # -- finding the code behind a name

    def body_of(self, name: str, near: str, inside: str = "") -> str:
        """The code of the function or class NAME, from the file closest to NEAR."""
        places = self.defs.get(name, ())
        if inside:
            places = [p for p in places if re.search(rf"\bclass\s+{re.escape(inside)}\b", self.texts[p[0]])]
        if not places or len(places) > 12:
            return ""
        close = lambda p: -len([1 for a, b in zip(PurePosixPath(p[0]).parts, PurePosixPath(near).parts, strict=False) if a == b])
        f, at = min(places, key=close)
        text = self.texts[f]
        if f.endswith(".py"):
            head = text.rfind("\n", 0, at) + 1
            indent = len(text[head:at]) - len(text[head:at].lstrip())
            end = re.compile(rf"\n(?:[ ]{{0,{indent}}})(?:def|class|@|async def)\b").search(text, at + 4)
            return text[at:min(end.start() if end else len(text), at + 5000)]
        brace = text.find("{", at)
        return text[at:min(block(text, brace), at + 5000)] if brace >= 0 else text[at:at + 1500]

    def resolve(self, f: str, spec: str) -> str | None:
        """The file that an import in F names."""
        if spec.startswith("."):
            parts = list(PurePosixPath(f).parent.parts)
            for p in spec.split("/"):
                if p == "..":
                    parts = parts[:-1]
                elif p != ".":
                    parts.append(p)
            base = "/".join(parts)
            stem = re.sub(r"\.(js|mjs|cjs|ts|tsx)$", "", base)
            for x in (*(stem + s for s in JS), *(f"{base}/index{s}" for s in JS)):
                if x in self.texts:
                    return x
            return None
        tail = spec.replace(".", "/")
        return next((x for x in self.texts if x.endswith((f"/{tail}.py", f"/{tail}/__init__.py")) or x == tail + ".py"), None)

    def imports(self, f: str) -> dict[str, str]:
        text, out = self.texts[f], {}
        for m in re.finditer(rf"(?:const|let|var)\s+(\w+|\{{[^}}]*\}})\s*=\s*(?:\w+\()?require\(\s*{Q}([^\"'`]+){Q}|"
                             rf"import\s+([^;\"']+?)\s+from\s+{Q}([^\"'`]+){Q}", text):
            to = self.resolve(f, m.group(2) or m.group(4))
            if to:
                for name in re.findall(r"\w+", (m.group(1) or m.group(3)).replace(" as ", " ")):
                    out[name] = to
        for m in re.finditer(r"^\s*from\s+(\.*[\w.]*)\s+import\s+(\([^)]*\)|[^\n]+)", text, re.MULTILINE):
            src = m.group(1)
            for name in re.findall(r"(\w+)(?:\s+as\s+(\w+))?", m.group(2).replace("(", "").replace(")", "")):
                dots = len(src) - len(src.lstrip("."))
                if dots:
                    folder = PurePosixPath(f).parent
                    for _ in range(dots - 1):
                        folder = folder.parent
                    mod = str(folder / src.lstrip(".").replace(".", "/")).rstrip("/")
                    tries = (f"{mod}/{name[0]}.py", f"{mod}/{name[0]}/__init__.py", f"{mod}.py", f"{mod}/__init__.py")
                    to = next((x for x in tries if x in self.texts), None)
                else:
                    to = self.resolve(f, f"{src}.{name[0]}") or self.resolve(f, src)
                if to:
                    out[name[1] or name[0]] = to
        return out

    def prefixes(self, f: str, seen: tuple = ()) -> list[str]:
        """What stands before the addresses written in F."""
        if f in seen or not self.mounts.get(f):
            return [""]
        out = {}
        for pre, by in self.mounts[f][:6]:
            for up in self.prefixes(by, (*seen, f)):
                out[join(up, pre) if up or pre else ""] = 1
        return list(out)[:6]

    def add(self, f: str, method: str, path: str, code: str = "", pre: list[str] | None = None) -> None:
        verbs = {"ALL": ("GET", "POST"), "ANY": ("GET", "POST"), "ROUTE": ("GET",)}.get(method.upper(), (method.upper(),))
        for verb in verbs:
            if verb not in ("GET", "POST", "PUT", "PATCH"):
                continue
            for p in self.prefixes(f) if pre is None else pre:
                full = template(join(p, path) if p or path else "/")
                if not usable(full):
                    continue
                r = self.routes.setdefault((verb, full), Route(verb, full))
                if code:
                    r.take(code)
                    r.named = True

    def handlers(self, f: str, call: str) -> str:
        """The code in CALL itself, and that of the functions it names."""
        out = [call]
        for name in list(dict.fromkeys(re.findall(r"\b([A-Za-z_]\w{2,})\b(?!\s*[:(=]|['\"`])", call[:600])))[:8]:
            if name not in ("req", "res", "next", "async", "await", "function", "return", "const", "app", "router"):
                out.append(self.body_of(name, f))
        return "\n".join(out)

    # -- one reader for each family of frameworks

    def javascript(self, f: str, text: str) -> None:
        for m in re.finditer(rf"\b[\w$.]*?(?:app|router|api|server|route|fastify|instance|handlers?)\w*(?:\.default)?\s*\.\s*({VERBS})\(\s*{Q}(/?[^\"'`\n]*){Q}",
                             text, re.IGNORECASE):
            self.add(f, m.group(1), m.group(2), self.handlers(f, text[m.end():block(text, m.start(), 6000)]))
        for m in re.finditer(rf"\.route\(\s*{Q}(/[^\"'`\n]*){Q}\s*\)", text):  # app.route("/x").get(a).post(b)
            for v in re.finditer(rf"\s*\.({VERBS})\(", text[m.end():m.end() + 1500]):
                call = text[m.end() + v.end():block(text, m.end() + v.start(), 3000)]
                self.add(f, v.group(1), m.group(1), self.handlers(f, call))
        for m in re.finditer(rf"method:\s*{Q}(\w+){Q}\s*,\s*(?:url|path):\s*{Q}(/[^\"'`]*){Q}|(?:url|path):\s*{Q}(/[^\"'`]*){Q}\s*,\s*method:\s*{Q}(\w+){Q}", text):
            self.add(f, m.group(1) or m.group(4), m.group(2) or m.group(3), text[m.end():m.end() + 1500])
        if "Controller" in text:  # NestJS and other decorators
            heads = [(m.start(), m.group(1) or "") for m in re.finditer(
                rf"\bController\)?\(\s*(?:\{{[^}}]*?path:\s*)?(?:{Q}([^\"'`]*){Q})?", text)]
            compiled = "__decorate" in text
            for m in re.finditer(rf"(?:@|\.)(Get|Post|Put|Patch|All)\)?\(\s*(?:{Q}([^\"'`]*){Q})?\s*\)", text):
                near = [h for at, h in heads if (at > m.start() if compiled else at < m.start())]
                pre = (near[0] if compiled else near[-1]) if near else ""
                self.add(f, m.group(1), join(pre, m.group(2) or ""), text[m.end():m.end() + 1200])

    def next_js(self, f: str, text: str) -> bool:
        """Next.js and others: the file's own name is the address."""
        parts = PurePosixPath(re.sub(r"\.\w+$", "", f)).parts
        path = lambda xs: "/" + "/".join(x for x in xs if not re.fullmatch(r"\(.*\)|@.*|index", x))
        if "app" in parts and parts[-1] == "route":
            at = len(parts) - 1 - parts[::-1].index("app")
            for v in ("GET", "POST", "PUT", "PATCH"):
                if re.search(rf"\b{v}\b", text):
                    self.add(f, v, path(parts[at + 1:-1]), text[:6000], [""])
            return True
        for i in range(len(parts) - 2):
            if parts[i:i + 2] == ("pages", "api"):
                for v in ("GET", "POST"):
                    self.add(f, v, path(parts[i + 1:]), text[:6000], [""])
                return True
        return False

    def python(self, f: str, text: str) -> None:
        own = {m.group(1): m.group(2) for m in re.finditer(
            r"(\w+)\s*(?::[^=\n]+)?=\s*(?:APIRouter|Blueprint|Router)\([^)]*?(?:url_)?prefix\s*=\s*[rf]?[\"']([^\"']*)[\"']", text, re.DOTALL)}
        after = lambda at: text[at:(e.start() if (e := re.compile(r"\n@|\nclass\s|\n    @").search(text, text.find("def ", at) + 4)) else at + 5000)][:5000]
        names = {m.group(1): m.group(2) for m in re.finditer(r"^\s*(\w+)\s*=\s*[\"']([\w/.-]{1,40})[\"']", text, re.MULTILINE)}
        for m in re.finditer(r"@(\w+(?:\.\w+)*)\.(route|get|post|put|patch|api_route|websocket)\(\s*(?:path\s*=\s*)?([rfb]?)[\"']([^\"']*)[\"']([^)]*)", text):
            who, verb, form, path, rest = m.groups()
            if "f" in form:  # f"/{Endpoint.search}": the last name is usually spelled like its value
                path = re.sub(r"\{(?:\w+\.)*(\w+)\}", lambda x: names.get(x.group(1)) or self.value(x.group(1)), path)
            verbs = re.findall(r"[A-Z]+", (re.search(r"methods\s*=\s*[\[({]([^\])}]*)", rest) or ["", ""])[1]) if verb in ("route", "api_route") else [verb]
            for v in verbs or ["GET"]:
                self.add(f, v, join(own.get(who.split(".")[-1], ""), path) if path != "" or own.get(who) else "/", after(m.end()))
        for m in re.finditer(r"\badd_url_rule\(\s*[\"']([^\"']+)[\"']|\(\s*r?[\"'](/[^\"']*)[\"']\s*,\s*(\w+Handler)\b", text):
            for v in ("GET", "POST"):
                self.add(f, v, m.group(1) or m.group(2), self.body_of(m.group(3), f) if m.group(3) else text[m.end():m.end() + 300])
        if "urlpatterns" in text or ".register(" in text or re.search(r"\b(re_)?path\(", text):
            self.django(f, text)

    def value(self, name: str) -> str:
        """A name used inside an address: endpoint = 'endpoint' in some other file."""
        if not hasattr(self, "_values"):
            self._values = {}
            for f, t in self.texts.items():
                if f.endswith(".py"):
                    for m in re.finditer(r"^\s*(\w+)\s*=\s*[\"']([\w/.-]{1,40})[\"']", t, re.MULTILINE):
                        self._values.setdefault(m.group(1), m.group(2))
        return self._values.get(name, name)

    def django(self, f: str, text: str) -> None:
        inside = [""]  # where the routers of this file are mounted
        for m in re.finditer(r"\b(?:re_)?(?:path|url)\(\s*r?[\"']([^\"']*)[\"']\s*,\s*include\(\s*\(?\s*(?:[\"']([\w.]+)[\"']|(\w+)\.urls|(\w+))", text):
            pre = m.group(1)
            if m.group(3):
                inside.append(pre)
        routers = re.findall(r"\.register\(\s*(?:prefix\s*=\s*)?r?[\"']([^\"']+)[\"']\s*,\s*(?:viewset\s*=\s*)?(?:\w+\.)*(\w+)", text)
        for name, view in routers:
            code = self.body_of(view, f)
            shape = re.search(r"serializer_class\s*=\s*(?:\w+\.)*(\w+)", code)  # Django REST: the fields are named there
            told = self.body_of(shape.group(1), f) if shape else ""
            listed = re.search(r"\bfields\s*=\s*[\[(]([^\])]*)", told)
            if not listed and (by := re.search(r"\bfields\s*=\s*([A-Z]\w+)", told)):
                listed = next(filter(None, (re.search(rf"^{by.group(1)}\s*=\s*[\[(]([^\])]*)", t, re.MULTILINE)
                                            for x, t in self.texts.items() if x.endswith(".py"))), None)
            wanted = re.findall(r"[\"'](\w+)[\"']", listed.group(1)) if listed else []
            for pre in inside[1:] or [""]:
                self.add(f, "GET", join(pre, name) + "/", code)
                self.add(f, "GET", join(pre, name, "{id}") + "/", code)
                self.add(f, "POST", join(pre, name) + "/", code)
                if (r := self.routes.get(("POST", template(join(pre, name) + "/")))) and wanted:
                    r.body.update(dict.fromkeys(w for w in wanted if w not in ("id", "url", "uuid")))
        for m in re.finditer(r"\b(?:re_)?(?:path|url)\(\s*r?[\"']([^\"']*)[\"']\s*,\s*(?!include)(?:\w+\.)*(\w+)", text):
            code = self.body_of(m.group(2), f)
            self.add(f, "GET", m.group(1) or "/", code)
            if re.search(r"request\.(POST|data|body)|def post\b|require_POST|FormView|CreateView|UpdateView", code):
                self.add(f, "POST", m.group(1) or "/", code)

    def php(self, f: str, text: str) -> None:
        spans = []  # a group and what stands before every address in it
        for m in re.finditer(rf"(?:prefix\(\s*{Q}([^\"'`]*){Q}\)|{Q}prefix{Q}\s*=>\s*{Q}([^\"'`]*){Q}|->(?:group|mount)\(\s*{Q}(/?[^\"'`]*){Q})", text):
            brace = text.find("{", m.end())
            if 0 <= brace - m.end() < 400:
                spans.append((brace, block(text, brace), next((g for g in m.groups() if g is not None), "")))
        base = "api" if f.endswith("routes/api.php") else ""
        before = lambda at: [join(base, *(p for a, b, p in spans if a < at < b), "") if base or any(a < at < b for a, b, _ in spans) else ""]
        for m in re.finditer(rf"(?:Route::|\$(?:\w+->)*\w*(?:app|router|route|group|klein|r)\w*->)({VERBS}|resource|apiResource)\(\s*{Q}([^\"'`\n]*){Q}([^;]*)", text, re.IGNORECASE):
            verb, path, rest = m.group(1), m.group(2), m.group(3)
            place = re.search(r"(\w+)::class\s*,\s*[\"'](\w+)|(\w+)(?:::class)?\s*[@:]\s*[\"']?(\w+)", rest)
            code = rest
            if place:
                a, b = place.group(1) or place.group(3), place.group(2) or place.group(4)
                code = self.body_of(b, f, a) or rest
            if "esource" in verb:
                for v, p in (("GET", path), ("POST", path), ("GET", path + "/{id}"), ("PUT", path + "/{id}")):
                    self.add(f, v, p, "", before(m.start()))
            else:
                self.add(f, verb, path, code, before(m.start()))
        heads = re.compile(rf"(?:#\[|@)(?:\w+\\)*Route\(\s*(?:path:\s*|path\s*=\s*|value\s*=\s*)?{Q}([^\"'`]*){Q}([^\n]*)")
        top = ""
        kind = re.search(r"^(?:final\s+|abstract\s+|readonly\s+)*class\s+\w+", text, re.MULTILINE)
        for m in heads.finditer(text):  # Symfony
            if kind and m.start() < kind.start():
                top = m.group(1)
                continue
            verbs = re.findall(r"GET|POST|PUT|PATCH", m.group(2) + text[m.end():m.end() + 200].split("function")[0]) or ["GET"]
            brace = text.find("{", text.find("function", m.end()))
            for v in dict.fromkeys(verbs):
                self.add(f, v, join(top, m.group(1)), text[m.end():min(block(text, brace), m.end() + 6000)] if brace > 0 else "", [""])

    def php_pages(self, files: dict[str, str]) -> None:
        """Programs without a framework: a file is an address."""
        tops = sorted({str(PurePosixPath(f).parent) for f in files if PurePosixPath(f).name == "index.php"}, key=lambda d: d.count("/"))
        if not tops:
            return
        root = next((t for t in tops if t.endswith(("/public", "/html", "/web", "/www", "/htdocs"))), tops[0])
        for f, text in files.items():
            if not f.startswith(root + "/") or not re.search(r"\$_(GET|POST|REQUEST)\b", text):
                continue
            if re.search(r"^\s*(abstract |final )?(class|trait|interface)\s+\w+", text, re.MULTILINE) and len(text) > 200:
                continue  # it is included by others and answers nothing itself
            path = f[len(root):]
            self.add(f, "GET", path, text[:60_000], [""])
            if "$_POST" in text or "$_REQUEST" in text:
                self.add(f, "POST", path, text[:60_000], [""])

    def java(self, f: str, text: str) -> None:
        kind = re.search(r"\b(class|interface)\s+\w+", text)
        top = ""
        for m in re.finditer(r"@(Get|Post|Put|Patch|Request)Mapping(?:\(([^)]*)\))?|@Path\(\s*\"([^\"]*)\"", text):
            path = m.group(3) or (re.search(r"\"([^\"]*)\"", m.group(2) or "") or ["", ""])[1]
            if kind and m.start() < kind.start():
                top = path
                continue
            verb = m.group(1) or (re.search(r"@(GET|POST|PUT|PATCH)\b", text[max(0, m.start() - 200):m.end() + 200]) or ["", "GET"])[1]
            if verb == "Request":
                verb = (re.search(r"RequestMethod\.(\w+)", m.group(2) or "") or ["", "GET"])[1]
            self.add(f, verb, join(top, path), text[m.end():m.end() + 1500])

    def go(self, f: str, text: str) -> None:
        groups = {m.group(1): m.group(2) for m in re.finditer(r"(\w+)\s*:?=\s*\w+\.Group\(\s*\"([^\"]*)\"", text)}
        for m in re.finditer(r"\b(\w+)\.(GET|POST|PUT|PATCH|Get|Post|Put|Patch|HandleFunc|Handle|Any)\(\s*\"(/[^\"]*)\"([^\n]*)", text):
            verb = "ANY" if m.group(2) in ("HandleFunc", "Handle") else m.group(2)
            self.add(f, verb, join(groups.get(m.group(1), ""), m.group(3)), self.handlers(f, m.group(4)))

    def ruby(self, f: str, text: str) -> None:
        stack: list[tuple[int, str]] = []
        for line in text.split("\n"):
            indent = len(line) - len(line.lstrip())
            while stack and stack[-1][0] >= indent and line.strip():
                stack.pop()
            pre = "/".join(p for _, p in stack)
            m = re.match(r"\s*(?:namespace|scope)\s+[:\"'/]*([\w/-]+)", line)
            if m and " do" in line:
                stack.append((indent, m.group(1)))
            elif m := re.match(r"\s*resources?\s+:(\w+)", line):
                for v, p in (("GET", m.group(1)), ("POST", m.group(1)), ("GET", m.group(1) + "/{id}"), ("PUT", m.group(1) + "/{id}")):
                    self.add(f, v, join(pre, p))
                if " do" in line:
                    stack.append((indent, m.group(1) + "/{id}"))
            elif m := re.match(r"\s*(get|post|put|patch)\s+[\"':]/?([\w/:.-]+)", line):
                self.add(f, m.group(1), join(pre, m.group(2)))

    def mount(self) -> None:
        for f, text in self.texts.items():
            ext = PurePosixPath(f).suffix
            if ext in JS:
                known = self.imports(f)
                for m in re.finditer(rf"\.(?:use|register|route)\(\s*{Q}(/[^\"'`\n]*){Q}\s*,([^;]{{0,400}})", text):
                    for name in re.findall(r"[A-Za-z_$]\w*", m.group(2)):
                        if known.get(name):
                            self.mounts[known[name]].append((m.group(1), f))
                    for spec in re.findall(rf"(?:require|import)\(\s*{Q}([^\"'`]+){Q}", m.group(2)):
                        if to := self.resolve(f, spec):
                            self.mounts[to].append((m.group(1), f))
                for m in re.finditer(r"\.use\(\s*([\w$.]+)\s*\)", text):  # mounted without a prefix: it may be mounted itself
                    to = known.get(m.group(1).split(".")[0])
                    if to and to != f:
                        self.mounts[to].append(("", f))
            elif ext == ".py":
                for m in re.finditer(r"\b(?:re_)?(?:path|url)\(\s*r?[\"']([^\"']*)[\"']\s*,\s*include\(\s*\(?\s*[\"']([\w.]+)[\"']", text):
                    if to := self.resolve(f, m.group(2)):
                        self.mounts[to].append((m.group(1), f))
                known = self.imports(f)
                for m in re.finditer(r"\.(?:include_router|register_blueprint|add_router)\(\s*(\w+)(?:\.\w+)*([^)]*)\)", text):
                    pre = re.search(r"prefix\s*=\s*f?[\"']([^\"']*)[\"']", m.group(2))
                    own = re.search(rf"^{m.group(1)}\s*=\s*APIRouter\([^)]*?prefix\s*=\s*[\"']([^\"']*)", text, re.MULTILINE)
                    to = known.get(m.group(1))
                    if to and to != f:
                        mine = re.search(r"^\w+\s*=\s*APIRouter\([^)]*?prefix\s*=\s*[\"']([^\"']*)", text, re.MULTILINE)
                        self.mounts[to].append((join(mine.group(1) if mine and not own else "", pre.group(1) if pre else ""), f))

    def read(self) -> list[Route]:
        self.mount()
        pages = {}
        for f, text in sorted(self.texts.items()):
            ext = PurePosixPath(f).suffix
            if ext in JS:
                if not self.next_js(f, text):
                    self.javascript(f, text)
            elif ext == ".py":
                self.python(f, text)
            elif ext in (".php", ".phtml"):
                pages[f] = text
                self.php(f, text)
            elif ext in (".java", ".kt"):
                self.java(f, text)
            elif ext == ".go":
                self.go(f, text)
            elif ext == ".rb" and ("routes" in f or "sinatra" in text):
                self.ruby(f, text)
        self.php_pages(pages)
        return self.order()

    def order(self) -> list[Route]:
        """What reads a value and does something with it comes first."""
        score = lambda r: (-(r.sink and bool(r.query or r.body)), -bool(r.query or r.body), -r.sink, r.path.count("{"), len(r.path))
        return sorted(self.routes.values(), key=score)


def documents(source: Path) -> list[Route]:
    """Descriptions of the API that come with the program."""
    import yaml

    out = []
    for f in sorted(p for p in source.rglob("*") if p.is_file() and re.search(r"(openapi|swagger)[\w.-]*\.(json|ya?ml)$", p.name, re.IGNORECASE))[:20]:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
            spec = json.loads(text) if f.suffix == ".json" else yaml.safe_load(text)
            base = spec.get("basePath") or re.sub(r"^https?://[^/]*", "", ((spec.get("servers") or [{}])[0].get("url") or ""))
            for path, ops in spec["paths"].items():
                for verb, op in ops.items():
                    if verb.upper() not in ("GET", "POST", "PUT", "PATCH") or not isinstance(op, dict):
                        continue
                    r = Route(verb.upper(), template(join(base if "{" not in base else "", path)), named=True)
                    for p in op.get("parameters") or []:
                        if isinstance(p, dict) and p.get("in") in ("query", "formData"):
                            (r.query if p["in"] == "query" else r.body)[p["name"]] = 1
                    if usable(r.path):
                        out.append(r)
        except (ValueError, KeyError, AttributeError, TypeError, IndexError, yaml.YAMLError):
            continue
    return out[:1500]


def compiled(source: Path) -> list[Route]:
    f = source / "ruleproof-compiled.routes"
    if not f.is_file():
        return []
    out = {}
    for method, path, names in json.loads(f.read_text(encoding="utf-8")):
        r = Route(method, template(path).replace("/*", ""), kind="form")
        (r.query if method == "GET" else r.body).update(dict.fromkeys(names))
        if usable(r.path) and len(r.path) > 1:
            out.setdefault((r.method, r.path), r)
    return list(out.values())
