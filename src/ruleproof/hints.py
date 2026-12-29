"""Read the target's source for routes, parameter names, switches and sample files.

Only text patterns, no execution. They widen the automatic scan; nothing is reported from them.
"""

from __future__ import annotations

import re
from pathlib import Path

from . import routes as readers

SKIP = {"node_modules", ".git", ".venv", "venv", "dist", "build", "__pycache__", ".next", "vendor",
        "target", "coverage", "tests", "test", "__tests__"}
CODE = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".php", ".go", ".java", ".kt"}
PARAMS = re.compile(
    r"(?:query_params|request\.args|request\.GET|searchParams|params|\$_GET)\s*(?:\.get(?:_all|list)?\(\s*|\[)"
    r"\s*[\"'](\w[\w-]*)[\"']|req(?:uest)?\.query\.(\w+)|c\.req\.query\(\s*[\"'](\w+)[\"']")
COMPARED = r"[^\n]{0,40}?(?:==|===|\bin\b)\s*[\[({]?\s*[\"']([\w-]{1,20})[\"']"


def files(source: Path, suffixes: set[str], limit: int = 3000):
    n = 0
    for folder, dirs, names in source.walk():
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for name in sorted(names):
            f = folder / name
            if f.suffix.lower() in suffixes and not f.is_symlink() and f.stat().st_size < 1_000_000:
                yield f
                n += 1
                if n >= limit:
                    return


FORM_FIELD = re.compile(r"\b\w*[fF]orm\w*\.get\(\s*[\"'](\w+)[\"']")
JSON_FIELD = re.compile(r"\b(?:body|payload|data|json)\.(\w+)\b(?!\s*\()")
EXPORTED = r"export\s+(?:const|(?:async\s+)?function)\s+%s\b"


def file_route(f: Path, text: str) -> list[list]:
    """React Router and Remix name the address of a page in its file name: app.items_.$id.tsx"""
    parts = f.parts
    if "routes" not in parts or parts[parts.index("routes") - 1] != "app":
        return []
    rest = list(parts[parts.index("routes") + 1:])
    if len(rest) > 1 and not rest[-1].startswith("route."):
        return []
    name = rest[0] if len(rest) > 1 else rest[0].rsplit(".", 1)[0]
    path = []
    for p in name.split("."):
        if p == "$":
            return []
        if p.startswith("_"):
            continue  # a layout or an index: not part of the address
        p = p.rstrip("_")
        path.append(f"{{{p[1:]}}}" if p.startswith("$") else p)
    out, url = [], "/" + "/".join(path)
    if re.search(EXPORTED % "loader", text) or re.search(r"export\s+default", text):
        out.append(["GET", url])
    if re.search(EXPORTED % "action", text):
        form = list(dict.fromkeys(FORM_FIELD.findall(text)))
        kind = "form" if form else "json"
        names = form or (list(dict.fromkeys(JSON_FIELD.findall(text))) if ".json()" in text else [])
        out.append(["POST", url, names[:20], kind])
    return out


def read(source: Path | None, most: int = 700) -> dict:
    """routes: [method, path, names in the body, kind of body, names in the address, its code does something
    with them, {name: a value the code knows}]"""
    out = {"routes": [], "params": [], "flags": [], "seeds": []}
    if source is None:
        return out
    params, flags, pages, texts = {}, {}, [], {}
    for f in files(source, CODE | {".phtml"}, 12000):
        text = f.read_text(encoding="utf-8", errors="replace")
        if len(text) > 200_000 and text.count("\n") < len(text) / 2000:
            continue  # a bundle of libraries for the browser
        name = f.relative_to(source)
        texts[name.as_posix()] = text
        pages += file_route(name, text)
        for m in PARAMS.finditer(text):
            name = next(g for g in m.groups() if g)
            params[name] = params.get(name, 0) + 1
            value = re.match(COMPARED, text[m.end():])
            if value:
                flags[(name, value.group(1))] = 1
    known = [*readers.documents(source), *readers.Code(texts).read(), *readers.compiled(source)]
    seen = {(p[0], p[1]) for p in pages}
    for r in known:
        if (r.method, r.path) not in seen:
            seen.add((r.method, r.path))
            pages.append([r.method, r.path, list(r.body)[:25], r.kind, list(r.query)[:25], r.sink, r.values])
    out["routes"] = pages[:most]
    out["params"], out["flags"] = list(params)[:60], [list(x) for x in flags][:30]
    for f in files(source, {".csv"}, 50):
        text = f.read_text(encoding="utf-8-sig", errors="replace")
        if 1 < text.count("\n") and len(text) < 200_000:
            out["seeds"].append({"name": f.name, "content": text})
    out["seeds"] = out["seeds"][:2]
    return out
