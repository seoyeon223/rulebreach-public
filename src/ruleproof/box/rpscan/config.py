"""Settings and leaks: mostly one request each, matched on content rather than status."""

import json
import re
from urllib.parse import urljoin

from .injection import cut, shown

FILES = [
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", "환경 변수 파일", "critical"),
    ("/.env.local", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", "환경 변수 파일", "critical"),
    ("/.env.production", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", "환경 변수 파일", "critical"),
    ("/.git/HEAD", r"^ref: refs/", "Git 저장소", "high"),
    ("/.git/config", r"\[core\]", "Git 저장소", "high"),
    ("/.svn/entries", r"^\d+\s", "SVN 저장소", "high"),
    ("/.DS_Store", r"^\x00\x00\x00\x01Bud1", "macOS 폴더 정보", "low"),
    ("/.htpasswd", r"(?m)^[\w.-]+:[$\w./]{10,}$", "비밀번호 파일", "critical"),
    ("/config.json", r'"[^"]*(password|secret|api_?key)[^"]*"\s*:\s*"[^"]+"', "설정 파일", "high"),
    ("/config.yml", r"(?mi)^\s*\w*(password|secret|key)\w*\s*:", "설정 파일", "high"),
    ("/wp-config.php.bak", r"DB_PASSWORD", "설정 백업", "critical"),
    ("/backup.sql", r"(?i)create table|insert into", "데이터베이스 백업", "critical"),
    ("/dump.sql", r"(?i)create table|insert into", "데이터베이스 백업", "critical"),
    ("/database.db", r"^SQLite format 3", "데이터베이스 파일", "critical"),
    ("/db.sqlite3", r"^SQLite format 3", "데이터베이스 파일", "critical"),
    ("/package.json.bak", r'"dependencies"', "패키지 목록 백업", "low"),
    ("/docker-compose.yml", r"(?m)^services:", "배포 설정", "medium"),
    ("/Dockerfile", r"(?m)^FROM \S+", "배포 설정", "low"),
    ("/id_rsa", r"PRIVATE KEY", "개인 키", "critical"),
    ("/server.key", r"PRIVATE KEY", "개인 키", "critical"),
    ("/phpinfo.php", r"<title>phpinfo|PHP Version", "PHP 정보", "medium"),
    ("/server-status", r"Apache Server Status", "서버 상태", "medium"),
    ("/actuator/env", r'"propertySources"', "Spring 관리 정보", "high"),
    ("/actuator/heapdump", r"^JAVA PROFILE", "Spring 메모리 덤프", "critical"),
    ("/actuator", r'"_links"', "Spring 관리 정보", "medium"),
    ("/metrics", r"(?m)^# HELP \w+", "서버 측정값", "medium"),
    ("/debug/pprof/", r"goroutine", "Go 디버그 정보", "medium"),
    ("/debug/vars", r'"memstats"', "Go 디버그 정보", "medium"),
    ("/console", r"Werkzeug|H2 Console", "디버그 콘솔", "high"),
    ("/__debug__/", r"djdt|Debug Toolbar", "디버그 도구", "medium"),
    ("/elmah.axd", r"Error Log for", "오류 기록", "medium"),
    ("/logs/", r"(?i)(access|error)\.log", "서버 기록", "medium"),
    ("/support/logs", r"(?i)access\.log", "서버 기록", "medium"),
]
FOLDERS = ("/ftp", "/uploads", "/upload", "/files", "/static", "/assets", "/backup", "/backups",
           "/public", "/images", "/data", "/tmp", "/encryptionkeys", "/logs", "/media")
SENSITIVE = re.compile(r"\.(bak|old|sql|sqlite|db|kdbx|key|pem|pub|p12|pyc|ya?ml|env|log|zip|t?gz|conf|ini)$",
                       re.IGNORECASE)
LISTING = re.compile(r"<title>(Index of|Directory listing for|listing directory) ?/?", re.IGNORECASE)
DEBUG = re.compile(r"Traceback \(most recent call last\)|Werkzeug Debugger|DEBUG = True|"
                   r"\bat [\w.<>$ \[\]]+ \((?:/|[A-Z]:\\|file:|node:)[^)]+:\d+:\d+\)|"
                   r"&nbsp; ?at .{0,80}\((?:/|file:|node:)|/node_modules/|"
                   r"at [\w.$]+\([\w]+\.java:\d+\)|Whoops, looks like|in /var/www/\S+ on line \d+|"
                   r"File &quot;/[^&]+&quot;, line \d+|\[SQL: ")
# a real one: letters follow, not the end of a hint such as "Begins with -----BEGIN PRIVATE KEY-----"
PRIVATE_KEY = (r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\[nr]|\s)*(?:[\w-]+: .{1,80}?(?:\\[nr]|\s)+){0,3}[A-Za-z0-9+/=]{40}")
KEYS = [("AWS 키", r"\bAKIA[0-9A-Z]{16}\b"), ("Google API 키", r"\bAIza[\w-]{35}\b"),
        ("Stripe 비밀 키", r"\bsk_live_\w{20,}"), ("GitHub 토큰", r"\bgh[pousr]_\w{36,}"),
        ("OpenAI 키", r"\bsk-(?:proj-)?[\w-]{32,}"), ("Anthropic 키", r"\bsk-ant-[\w-]{32,}"),
        ("Slack 토큰", r"\bxox[abprs]-[\w-]{20,}"), ("개인 키", PRIVATE_KEY)]


def exposed(scan, path, pattern, what, severity):
    a = scan.client.send("GET", path)
    if a.status == 0:
        return
    scan.mark("exposed-file", path)
    body = a.body[:200000].decode("latin-1") if a.body[:1] == b"\0" else a.text
    if a.ok and re.search(pattern, body) and body != scan.missing.text \
            and not ("html" in a.kind and re.search(r"(?m)\^", pattern) and "<html" in body[:500]):
        scan.found("exposed-file", path, f"로그인 없이 {what}이(가) 열렸습니다.".replace(
            "이(가)", "가" if (ord(what[-1]) - 0xAC00) % 28 == 0 and what[-1] >= "가" else "이"),
            f"GET {path}", redact(body[:500]), severity)


COPIES = (".bak", ".old", "~", ".orig", ".save", ".txt")
SOURCE = re.compile(r"<\?php|<%@|^\s*(import |from \w+ import|package |using )|\bmysqli?_connect\(", re.MULTILINE)


def copies(scan, path):
    """An old copy of a program next to the program shows its source."""
    here = scan.client.send("GET", path).text
    for name in (*(path + x for x in COPIES), path.rsplit(".", 1)[0] + ".bak"):
        a = scan.client.send("GET", name)
        if a.ok and SOURCE.search(a.text) and not SOURCE.search(here):
            scan.found("exposed-file", name, "프로그램의 예전 사본이 그대로 열려 소스 코드가 보였습니다.", f"GET {name}",
                       redact(a.text[:500]), "high")
            return
    scan.mark("exposed-file", path)


def diagnostics(scan, r):
    """A page of the target that prints the server's settings, whatever its address."""
    if r.method != "GET" or r.path == "/phpinfo.php":
        return
    a = scan.baseline(r)
    if a.ok and re.search(r"<title>phpinfo\(\)|<title>PHP [\d.]+[^<]*phpinfo", a.text):
        scan.found("exposed-file", scan.where(r), "PHP의 설정과 환경 변수가 모두 보이는 화면입니다.", r.show(), redact(cut(a.text, "phpinfo")),
                   "medium")


def redact(text):
    return re.sub(r"(?i)((?:pass|secret|key|token)\w*[\"']?\s*[:=]\s*[\"']?)[^\s\"']{4,}", r"\1(가림)",
                  text)


def folder(scan, path):
    a = scan.client.send("GET", path)
    if a.status in range(300, 400) and a.header("location").rstrip("/").endswith(path):
        a = scan.client.send("GET", path + "/")
    if a.status == 0:
        return
    scan.mark("dir-listing", path)
    if a.ok and (LISTING.search(a.text) or a.text.lower().count("<title>index of")):
        scan.found("dir-listing", path, "폴더 주소를 열자 파일 목록이 보였습니다.", f"GET {path}",
                   cut(a.text, "<title>"))
        listed(scan, path, a.text)


def listed(scan, folder_path, text):
    """Files a listing shows: which open, and do the refused ones open under another spelling?"""
    names = [n for n in dict.fromkeys(re.findall(r"""href=["']?([^"'?#>\s]+)""", text))]
    paths = [p for p in (urljoin(base, n) for n in names for base in (folder_path + "/", folder_path))
             if p.startswith(folder_path + "/") and not p.endswith("/") and "." in p.rsplit("/", 1)[-1]]
    opened = []
    for p in list(dict.fromkeys(paths))[:40]:
        a = scan.client.send("GET", p)
        scan.mark("exposed-file", p)
        if a.ok and SENSITIVE.search(p):
            opened.append(p)
        if a.status not in (401, 403):
            continue
        scan.mark("access-bypass", f"GET {p}")
        for tail in ("%2500.md", "%2500.pdf", "%00.md", ".", "%20", "/", ";.md", "?.md"):
            b = scan.client.send("GET", p + tail)
            if b.ok and len(b.body) > 20 and b.text != scan.missing.text and "html" not in b.kind:
                scan.found("access-bypass", f"GET {p}", f"그냥 요청하면 {a.status}로 막히지만 주소 끝에 "
                           f"`{tail}`를 붙이면 파일 {len(b.body):,}바이트를 받았습니다.",
                           f"GET {p}{tail}", redact(b.text[:300]) if b.text.isprintable() else "")
                break
    if opened:
        scan.found("exposed-file", folder_path, "목록에 보이는 내부 파일이 로그인 없이 열렸습니다: "
                   + ", ".join(f"`{p.rsplit('/', 1)[-1]}`" for p in opened[:8]),
                   f"GET {opened[0]}", "", "medium")


def errors(scan, r):
    """Break the request in ways any client could and look for internals in the answer."""
    if scan.baseline(r).status == 0:
        return
    where, me = scan.where(r), scan.me()
    scan.mark("debug-error", where)
    if DEBUG.search(scan.baseline(r).text) and scan.baseline(r).ok:
        return
    tries = [(r.show(p, v, session=me), lambda p=p, v=v: r.send(scan.client, me, p, v))
             for p in r.points() for v in ("'", "\0", "[]", "9" * 40)]
    if r.writes:
        method, path, _, _ = r.build()
        h = {"Content-Type": "application/json"}
        tries += [(f"{method} {path}\nContent-Type: application/json\n\n{b}",
                   lambda b=b: scan.client.send(method, path, me, h, b.encode()))
                  for b in ("{", "[]", "{}", "null")]
    for show, go in tries:
        a = go()
        m = DEBUG.search(a.text)
        if m and a.status >= 400:
            same = scan.same_errors[m.group(0)] = scan.same_errors.get(m.group(0), 0) + 1
            if same > 8:  # one page shows the errors of the whole program
                return
            danger = "Werkzeug Debugger" in a.text and "EVALEX = true" in a.text
            scan.found("debug-error", where,
                       "잘못된 값을 보내자 코드 위치나 SQL 문장이 담긴 오류 화면이 나왔습니다."
                       + (" 서버에서 코드를 실행할 수 있는 디버그 콘솔도 켜져 있습니다." if danger else ""),
                       show, cut(a.text, m.group(0)), "high" if danger else "")
            return


def cors(scan, r):
    if r.method != "GET" or scan.baseline(r).status == 0:
        return
    where, me = scan.where(r), scan.me()
    scan.mark("cors", where)
    for origin in ("https://rp-evil.example", "null"):
        a = r.send(scan.client, me, headers={"Origin": origin})
        if a.header("access-control-allow-origin") == origin and a.ok:
            creds = a.header("access-control-allow-credentials").lower() == "true"
            cookies = bool(me and me.cookies)
            if not creds:
                continue
            scan.found("cors", "모든 요청" if len(scan.surface.reqs) > 3 else where,
                       f"`Origin: {origin}`을 보내자 그 출처에 로그인 정보가 담긴 응답을 읽도록 "
                       "허용했습니다.", r.show(session=me) + f"\nOrigin: {origin}",
                       "\n".join(f"{k}: {v}" for k, v in a.headers
                                 if k.lower().startswith("access-control")),
                       "" if cookies else "medium")
            return


def headers(scan):
    path, page = next(((r.build()[1], scan.baseline(r)) for r in scan.surface.reqs.values()
                       if r.method == "GET" and "html" in scan.baseline(r).kind
                       and scan.baseline(r).ok), ("", None))
    if page is None:
        scan.skip("security-headers", "HTML 화면이 없음")
    else:
        scan.mark("security-headers", "모든 화면")
        csp = page.header("content-security-policy")
        gone = []
        if not csp:
            gone.append("Content-Security-Policy")
        if "frame-ancestors" not in csp and not page.header("x-frame-options"):
            gone.append("X-Frame-Options 또는 frame-ancestors")
        if page.header("x-content-type-options").lower() != "nosniff":
            gone.append("X-Content-Type-Options")
        if gone:
            scan.found("security-headers", "모든 화면", f"`{path}` 화면의 응답에 " + ", ".join(gone)
                       + " 헤더가 없습니다.", f"GET {path}", "\n".join(f"{k}: {v}" for k, v in page.headers))
    any_answer = page or scan.missing
    scan.mark("version-banner", "모든 응답")
    for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        v = any_answer.header(name)
        if re.search(r"\d+\.\d+", v):
            scan.found("version-banner", "모든 응답", f"`{name}: {v}` 헤더가 나옵니다.", "GET /",
                       f"{name}: {v}")
            return


def scripts(scan, path):
    a = scan.client.send("GET", path)
    if not a.ok or a.kind.endswith("html"):
        return
    scan.mark("client-secret", path)
    for what, pattern in KEYS:
        m = re.search(pattern, a.text)
        if m:
            # Browser keys for Google Maps and Firebase are public by design.
            sev = "low" if what == "Google API 키" else ""
            scan.found("client-secret", path, f"{what} 형식의 값 `{m.group(0)[:8]}…`이 들어 있습니다.",
                       f"GET {path}", "", sev)
    if not path.split("?")[0].endswith((".js", ".mjs")):
        return
    scan.mark("source-map", path)
    m = re.search(r"//[#@] sourceMappingURL=(?!data:)(\S+)\s*$", a.text[-500:])
    url = urljoin(path, m.group(1)) if m else path.split("?")[0] + ".map"
    data = scan.client.send("GET", url).json() if url.startswith("/") else None
    if isinstance(data, dict) and data.get("sourcesContent"):
        scan.maps.append((path, url, data))


def open_sources(scan):
    """One setting of the build: a finding for each of its files would bury the rest."""
    for path, url, data in sorted(scan.maps, key=lambda x: (-len(x[2]["sourcesContent"]), x[0]))[:1]:
        more = f" 이런 파일이 모두 {len(scan.maps)}개입니다." if len(scan.maps) > 1 else ""
        scan.found("source-map", path, f"`{url}`에서 원본 파일 {len(data['sourcesContent'])}개의 내용을 "
                   f"받을 수 있습니다.{more}", f"GET {url}", json.dumps(data.get("sources", [])[:8]))


def graphql(scan):
    for path in ("/graphql", "/api/graphql", "/v1/graphql", "/query"):
        q = json.dumps({"query": "{__schema{types{name}}}"}).encode()
        a = scan.client.send("POST", path, None, {"Content-Type": "application/json"}, q)
        data = a.json()
        if isinstance(data, dict) and ("data" in data or "errors" in data) and a.status in (200, 400):
            scan.mark("graphql-schema", path)
            if (data.get("data") or {}).get("__schema"):
                scan.found("graphql-schema", path, "로그인 없이 구조 조회 질의에 답했습니다.",
                           f"POST {path}\n\n{q.decode()}", shown(a))
            return
    scan.skip("graphql-schema", "GraphQL 주소가 없음")


def run(scan):
    scan.log("설정과 정보 노출")
    scan.missing = scan.client.send("GET", "/rp-no-such-page-71")
    scan.pool(exposed, FILES)
    seen = {"/" + s.split("/")[1] for s in scan.assets if s.count("/") > 1}
    scan.pool(folder, sorted({*FOLDERS, *seen}))
    programs = {r.path for r in scan.surface.reqs.values() if re.search(r"\.(php|jsp|aspx?|cgi|py|pl|rb)$", r.path)}
    scan.pool(copies, sorted(programs)[:200])
    reqs = list(scan.surface.reqs.values())
    scan.pool(errors, [r for r in reqs if not r.writes])  # the rest after the reading attacks
    scan.pool(cors, reqs)
    scan.pool(diagnostics, reqs)
    headers(scan)
    scan.maps = []
    scan.pool(scripts, sorted(scan.assets)[:80])
    open_sources(scan)
    graphql(scan)
