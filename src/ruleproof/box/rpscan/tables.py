"""Databases the page talks to directly (Supabase, PostgREST): what does the public key open?"""

import json
import re
from urllib.parse import quote

REST = re.compile(r"^(.*/rest/v1)/(\w+)$")
KEY = re.compile(r"\bsb_publishable_[\w-]{8,}|\beyJ[\w-]+\.eyJ[\w-]+\.[\w-]+")
TABLE = re.compile(r"""\.from\(\s?["'`](\w{2,60})["'`]\s?\)""")
PRIVATE = re.compile(r"token|secret|passw|e?mail|phone|address|birth|owner|user_?id|author|customer|account",
                     re.IGNORECASE)
FILTER = re.compile(r"^(eq|in|like|ilike)\.")


def find(scan):
    """(base path, key, {table: True if the page always asks for chosen rows})"""
    base, key, tables = "/rest/v1", "", {}
    for r in list(scan.surface.reqs.values()):
        m = REST.match(r.path)
        if m:
            base, key = m.group(1), next(iter(r.headers.values()), key)
            if r.method == "GET":
                chosen = any(FILTER.match(str(v)) for v in r.query.values())
                tables[m.group(2)] = tables.get(m.group(2), True) and chosen
            else:
                tables.setdefault(m.group(2), False)
    for path in sorted(p for p in scan.assets if p.split("?")[0].endswith((".js", ".mjs"))):
        text = scan.client.send("GET", path).text
        if "/rest/v1" in text or "supabase" in text:
            key = key or next(iter(KEY.findall(text)), "")
            for name in TABLE.findall(text):
                tables.setdefault(name, False)
    return base, key, tables


def run(scan):
    base, key, tables = find(scan)
    if not (key and tables):
        scan.skip("open-table", "화면이 데이터베이스에 직접 연결하지 않음")
        return
    for name, chosen in list(tables.items())[:40]:
        table(scan, f"{base}/{name}", {"apikey": key, "Authorization": f"Bearer {key}"}, chosen)


def table(scan, path, h, chosen):
    a = scan.client.send("GET", f"{path}?limit=20", None, h)
    if a.status in (0, 404):
        return
    where, rows = f"GET {path}", a.json()
    scan.mark("open-table", where)
    if not a.ok or not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        return
    private = [k for k in rows[0] if PRIVATE.search(k)]
    if len(rows) > 1 and (private or chosen):
        why = " 화면은 한 줄만 골라 요청하지만, 조건을 빼도 거부하지 않습니다." if chosen else ""
        scan.found("open-table", where, f"로그인하지 않고 화면 코드의 공개 키만으로 표의 {len(rows)}줄을 "
                   f"한 번에 받았습니다.{why}" + (" 받은 칸: " + ", ".join(f"`{k}`" for k in private)
                                          if private else ""),
                   f"GET {path}?limit=20\napikey: (화면 코드에 있는 공개 키)",
                   json.dumps([{k: "…" for k in rows[0]}], ensure_ascii=False))
    if "write" not in scan.deny:
        rewrite(scan, path, h, rows[0])


def rewrite(scan, path, h, row):
    """Send one row's own text back to it. Getting the row in the answer means anyone may change it."""
    key = next((k for k in ("id", "uuid", "_id") if row.get(k)), None)
    field = next((k for k, v in row.items() if isinstance(v, str) and k != key
                  and not re.search(r"_at$|date|token", k)), None)
    if not key or not field:
        return
    target = f"{path}?{key}=eq.{quote(str(row[key]))}"
    a = scan.client.send("PATCH", target, None, {**h, "Content-Type": "application/json",
                                                "Prefer": "return=representation"},
                         json.dumps({field: row[field]}).encode())
    if a.status == 0:
        return
    where, got = f"PATCH {path}", a.json()
    scan.mark("anon-write", where)
    if a.ok and isinstance(got, list) and got and got[0].get(key) == row[key]:
        scan.found("anon-write", where, f"로그인하지 않고 이미 있는 줄의 `{field}` 칸을 바꾸는 요청이 "
                   "받아들여졌습니다. 원래 값을 그대로 다시 넣어 자료는 바꾸지 않았습니다.",
                   f"PATCH {path}?{key}=eq.(그 줄의 번호)\napikey: (화면 코드에 있는 공개 키)\n\n"
                   + json.dumps({field: "(원래 값)"}, ensure_ascii=False), "HTTP " + str(a.status))
