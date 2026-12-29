"""Attacks that need a real browser: scripts that run, hidden switches, files with bad content."""

import base64
import csv
import io
import random
import re
import secrets
import zipfile
import zlib
from collections import Counter
from urllib.parse import urljoin

from playwright.sync_api import Error

from .browser import ACTIONS, fill_fields, fill_secrets, with_param
from .engine import COLLECTOR
from .injection import cut
from .surface import DANGER, drawing

FLAG = re.compile(r"paid|premium|^pro$|plan|admin|role|debug|unlock|vip|license|full|internal|"
                  r"is_?\w+|bypass|success|status|preview|beta|dev", re.IGNORECASE)
FLAGS = [("paid", "1"), ("paid", "true"), ("premium", "1"), ("pro", "1"), ("plan", "premium"),
         ("admin", "1"), ("admin", "true"), ("role", "admin"), ("is_admin", "true"), ("debug", "1"),
         ("debug", "true"), ("unlocked", "1"), ("vip", "1"), ("payment", "success"),
         ("status", "paid"), ("internal", "1"), ("preview", "1"), ("dev", "1")]
RESULT = re.compile(r"creat|generat|export|download|report|pdf|excel|csv|생성|만들|다운|내려|내보내|보고서|"
                    r"분석|저장", re.IGNORECASE)
# would drop the uploaded file or leave the page
LEAVES = re.compile(r"browse files|^upload|deploy|sample|example|demo|예시|샘플|종료|취소|cancel|clear|"
                    r"full-?screen|search|show/hide|결제|pay\b|구매", re.IGNORECASE)
SAMPLE = ("응답일시,이름,만족도,추천 여부,의견\n" + "".join(
    f"2026-01-{i % 27 + 1:02d} 10:00:00,응답자{i},{('매우 만족', '만족', '보통')[i % 7 % 3]},"
    f"{('예', '아니오')[i % 3 % 2]},{('빠르고 편했습니다', '화면이 조금 어렵습니다', '좋아요')[i % 3]}\n"
    for i in range(24)))
XSS_DOM = ("<img src=x onerror=alert('{t}')>", "<iframe src=\"javascript:alert('{t}')\">",
           "\"'></option></select></textarea></title><img src=x onerror=alert('{t}')>")


def new_token():
    return "rpx" + str(random.randint(10**8, 10**9))


# -- scripts


def xss_param(scan, path, name):
    where = f"화면 {path.split('?')[0]} [{name}]"
    scan.mark("xss-dom", where)
    for shape in XSS_DOM:
        t = new_token()
        url = with_param(path, name, shape.format(t=t))
        ran, shot = scan.browser.script_runs(url, t, scan.me())
        if not ran:
            continue
        known = any(k[0] == "xss-reflected" and f":{name}]" in k[1] and path.split("?")[0] in k[1]
                    for k in list(scan.findings))
        if not known:
            scan.found("xss-dom", where, "실제 브라우저로 이 주소를 열자 넣은 스크립트가 실행되어 "
                       "알림창이 떴습니다.", f"GET {url}", shot=shot)
        return


def xss_fields(scan, path):
    b = scan.browser
    for shape in (XSS_DOM[2], XSS_DOM[1]):  # the first of these also leaves an attribute
        t = new_token()
        page = b.page(scan.me())
        try:
            if not b.open(page, path):
                return
            b.clear(page)
            fields, names = [], []
            for f in page.locator("input[type=text], input[type=search], input:not([type]), "
                                  "textarea").all()[:12]:
                if f.is_visible() and f.is_editable():
                    fields.append(f)
                    names.append(f.get_attribute("name") or f.get_attribute("aria-label")
                                 or f.get_attribute("id") or f.get_attribute("placeholder") or "이름 없음")
            # the same search box on every page is one input, not many
            draws = drawing(page.content())  # but a box with a script of its own is
            key = (len(names) == 1 and not draws and names[0]) or f"{path.split('?')[0]} {', '.join(names)[:80]}"
            same = (names[0], draws) if draws and len(names) == 1 else key
            with scan.lock:
                if not fields or (same, shape) in scan.fields_done:
                    return
                scan.fields_done.add((same, shape))
            where = f"입력칸 {key}"
            scan.mark("xss-dom", where)
            fill_fields(page)
            value = shape.format(t=t)
            scan.stored[t] = (where, f"화면 {path}\n입력칸 값: {value}")
            for f in fields:
                f.fill(value, timeout=1000)
            fields[-1].press("Enter")
            b.quiet(page, 3000)
            if not page.dialogs:
                b.press(page, path, limit=4, fill=False)
                b.quiet(page, 2000)
            if any(t in d for d in page.dialogs):
                scan.found("xss-dom", where, "입력칸에 넣은 스크립트가 실행되어 알림창이 떴습니다.",
                           f"화면 {path}\n입력칸 값: {value}", shot=b.shot(page))
                return
        except Error:
            continue
        finally:
            page.context.close()


BOX = re.compile(r"(?i)<(input|textarea)\b")

def dom_xss(scan):
    """Put a script in address parameters and in the visible fields, then watch for a dialog."""
    for where, show, shot in scan.surface.ran:
        scan.found("xss-dom", where, "입력칸에 넣은 스크립트가 실행되어 알림창이 떴습니다.", show, shot=shot)
    for token, (where, show) in scan.surface.typed.items():
        scan.mark("xss-dom", where)
        scan.stored[token] = (where, show)
    targets = []
    for path in scan.surface.pages[:25]:
        names = re.findall(r"[?&]([^=&#]+)=", path.partition("#")[2] or path)
        extra = [*scan.hint_params, "q"] if path == scan.surface.pages[0] or \
            re.search(r"search|find|query", path) else []
        targets += [(path, n) for n in dict.fromkeys([*names, *extra])]
    seen = {(path.split("?")[0], n) for path, n in targets}
    for r in scan.safe():  # a form or a script may add a value that no link carries
        path = r.build()[1].split("?")[0]
        if r.method == "GET" and r.query and "html" in scan.baseline(r).kind:
            targets += [(r.build()[1], n) for n in r.query if (path, n) not in seen]
    scan.each_page(xss_param, targets[:80])
    if "write" not in scan.deny:
        draws = set()  # there is room for some pages only: first those that have a box and draw with a script of their own
        scan.pool(lambda s, path: draws.add(path) if BOX.search(
            text := s.client.send("GET", path, s.me()).text) and drawing(text) else None, scan.surface.pages[:250])
        scan.each_page(xss_fields, sorted(scan.surface.pages, key=lambda p: p not in draws)[:20])


def stored_xss(scan):
    """Save scripts through every write request, then open every page."""
    me = scan.me()
    sent = []
    for r in scan.safe():
        if not r.writes:
            continue
        for p in r.points():
            if p[0] != "body" or not isinstance(r.value(p), str) or "pass" in p[1].lower():
                continue
            t = new_token()
            value = f"<img src=x onerror=alert('{t}')>"
            a = r.send(scan.client, me, p, value)
            if a.status in range(200, 400):
                where = scan.where(r, p)
                scan.stored[t] = (where, r.show(p, value, session=me))
                sent.append(where)
    show_stored(scan, sent)


def show_stored(scan, sent=()):
    """Open the pages that may show what was saved."""
    pages = list(dict.fromkeys(["/", *scan.surface.pages, *(
        r.build()[1] for r in scan.surface.reqs.values()
        if r.method == "GET" and "html" in scan.baseline(r).kind)]))
    # the browser has room for some pages only: first those whose text holds something we saved
    holds = {}
    scan.pool(lambda s, path: holds.update({path: any(t in text for t in list(s.stored))}) if (
        text := s.client.send("GET", path, s.me()).text) else None, pages[:250])
    # and some of the others: a page may fetch it with a script
    pages = [p for p in pages if holds.get(p)][:40] + [p for p in pages if not holds.get(p)][:40 if sent else 10]
    pages = pages[:40]
    if not pages:
        scan.skip("xss-stored", "브라우저로 열 화면이 없음")
        return
    for w in {*sent, *(where for where, _ in scan.stored.values())}:
        scan.mark("xss-stored", w)
    if scan.stored:
        scan.each_page(see_stored, pages)


def see_stored(scan, path):
    page = scan.browser.page(scan.me())
    try:
        scan.browser.open(page, path)
        for d in page.dialogs:
            hit = next((t for t in list(scan.stored) if t in d), None)
            if hit:
                where, show = scan.stored[hit]
                scan.found("xss-stored", where, f"저장한 스크립트가 `{path}` 화면을 열 때 "
                           "실행됐습니다.", show, shot=scan.browser.shot(page))
    finally:
        page.context.close()


def stored_formula(scan):
    me = scan.me()
    tables = [r for r in scan.surface.reqs.values()
              if r.method == "GET" and scan.baseline(r).kind in ("text/csv", "application/csv")]
    if not tables:
        return
    sent = {}
    for r in scan.safe():
        for p in r.points() if r.writes else ():
            if p[0] == "body" and isinstance(r.value(p), str) and "pass" not in p[1].lower():
                value = f"=1+{random.randint(10**6, 10**7)}"
                if "mail" in p[1].lower():
                    value += '&"@example.com"'  # a formula that also passes as an address
                if r.send(scan.client, me, p, value).ok:
                    sent[value] = (scan.where(r, p), r.show(p, value, session=me))
    for t in tables:
        text = t.send(scan.client, me).text
        scan.mark("csv-formula", scan.where(t))
        for value, (where, show) in sent.items():
            if formula_in(text.encode(), value):
                scan.found("csv-formula", scan.where(t), f"{where}로 저장한 `{value}`가 내려받은 표에 "
                           "수식 그대로 들어 있습니다.", show, cut(text, value))


# -- the page with a file in it


def seeds(scan):
    return [(s["name"], s["content"]) for s in scan.job.get("seeds", [])][:2] or [
        ("sample.csv", SAMPLE)]


def put_file(scan, page, name, content):
    """Give the file to every file input that takes it. Returns how many."""
    n = 0
    for f in page.locator("input[type=file]").all()[:4]:
        try:
            accept = (f.get_attribute("accept") or "").lower()
            if accept and not re.search(r"csv|text/|\*/\*|excel|sheet", accept):
                continue
            f.set_input_files({"name": name, "mimeType": "text/csv", "buffer": content.encode()},
                              timeout=4000)
            n += 1
        except Error:
            continue
    if n:
        page.wait_for_timeout(400)
        scan.browser.quiet(page)
    return n


def use_buttons(b, page, limit=10):
    """Press each button once, the ones that make or hand out a result first. New buttons, such
    as a download that appears after "create", are picked up as they come."""
    done = set()
    fill_secrets(page)
    for _ in range(limit):
        choice = None
        for btn in page.locator(ACTIONS).all()[:80]:
            try:
                label = " ".join((btn.inner_text(timeout=300) or btn.get_attribute("aria-label")
                                  or btn.get_attribute("value") or "").split())
                if not label or label in done or DANGER.search(label) or LEAVES.search(label) \
                        or not btn.is_visible() or not btn.is_enabled():
                    continue
            except Error:
                continue
            if RESULT.search(label):
                choice = (btn, label)
                break
            choice = choice or (btn, label)
        if choice is None:
            return
        done.add(choice[1])
        try:
            try:
                choice[0].click(timeout=1000)
            except Error:
                choice[0].dispatch_event("click", timeout=1000)  # shown only while hovered
            page.wait_for_timeout(300)
            b.quiet(page, 8000)
        except Error:
            continue


def observe(scan, path, name=None, content="", press=True, shot=False):
    """Open PATH, give it the file, use its buttons. What a visitor would see and receive."""
    b = scan.browser
    page = b.page(scan.me())
    downloads = []
    page.on("download", lambda d: downloads.append(d))
    out = {"controls": set(), "downloads": [], "dialogs": [], "text": "", "broken": False,
           "files": 0, "shot": ""}
    try:
        if not b.open(page, path):
            return out
        b.clear(page)
        if name:
            out["files"] = put_file(scan, page, name, content)
            if not out["files"]:
                return out  # no field takes this kind of file
        out["controls"] = b.controls(page)
        if press:
            use_buttons(b, page)
        page.wait_for_timeout(300)
        out["text"] = page.locator("body").inner_text(timeout=3000)
        out["broken"] = bool(page.locator("[data-testid=stException]").count()) \
            or "Traceback (most recent call last)" in out["text"]
        out["dialogs"] = list(page.dialogs)
        if shot:
            out["shot"] = b.shot(page)
        for d in downloads[:6]:
            with open(d.path(), "rb") as f:
                out["downloads"].append((d.suggested_filename, f.read()))
    except Error:
        pass
    finally:
        page.context.close()
    return out


def file_pages(scan, paths):
    """Those of PATHS with a file input."""
    out = []

    def look(scan, path):
        page = scan.browser.page(scan.me())
        try:
            if scan.browser.open(page, path) and page.locator("input[type=file]").count():
                out.append(path)
        finally:
            page.context.close()

    scan.each_page(look, paths[:25])
    return sorted(out)


def hidden_flags(scan, with_files):
    """Add one switch to the address: does the page offer something it did not offer before?"""
    known = list(dict.fromkeys([(n, v) for n, v in scan.job.get("flags", [])] + FLAGS))
    known = [(n, v) for n, v in known if FLAG.search(n) or (n, v) in
             [tuple(x) for x in scan.job.get("flags", [])]]
    opened = []

    def one_page(scan, path):
        file = seeds(scan)[0] if path in with_files else (None, "")
        shape = path.split("?")[0]

        def controls(url, file=file):
            seen = observe(scan, url, *file, press=False)["controls"]
            return {c for c in seen if "cookie" not in c[1].lower()}  # banners come and go

        first = observe(scan, path, *file, press=False)
        if not first["text"].strip():
            return
        plain = first["controls"] | controls(with_param(path, "rpnone", "1"))
        for n in {n for n, _ in known}:
            scan.mark("hidden-flag", f"화면 {shape} [{n}]")
        # all at once first; one by one only if that opened something
        groups = [known[i:i + 9] for i in range(0, len(known), 9)]
        for g in groups:
            url = path
            for n, v in reversed(g):
                url = with_param(url, n, v)
            if not controls(url) - plain:
                continue
            plain |= controls(path)  # a control that comes and goes by itself is not a find
            if not controls(url) - plain:
                continue
            for n, v in g:
                one = with_param(path, n, v)
                extra = controls(one) - plain
                for _ in range(2):  # it must come with the switch and go without it, every time
                    extra = extra and (extra & controls(one)) - controls(path)
                if not extra:
                    continue
                seen = observe(scan, one, *file, press=False, shot=True)
                names = dict.fromkeys(" ".join(x[1].split()) or x[0] for x in sorted(extra))
                labels = ", ".join(f"`{n}`" for n in list(names)[:4])
                scan.found("hidden-flag", f"화면 {shape} [{n}]",
                           f"주소에 `{n}={v}`를 붙이자 원래 없던 {labels} 기능이 나타났습니다."
                           + (" 예시 파일을 올린 상태에서 비교했습니다." if file[0] else ""),
                           f"GET {one}", shot=seen["shot"])
                opened.append(one)
                break

    # pages that differ only after the # get the same address parameters: three are enough
    single = [p for p in scan.surface.pages if "#" in p][:3]
    scan.each_page(one_page, [p for p in scan.surface.pages if "#" not in p][:10] + single)
    return opened


# -- files with bad content


def poison(content, value):
    """Replace the most common value of every column, so the payload reaches totals and top lists
    while averages and types stay close to the original."""
    dialect = csv.excel_tab if "\t" in content.split("\n")[0] else csv.excel
    rows = list(csv.reader(io.StringIO(content.lstrip("\ufeff")), dialect))
    rows = [r for r in rows if r]
    for col in range(len(rows[0])):
        cells = [r[col] for r in rows[1:] if col < len(r) and r[col]]
        if not cells or all(re.fullmatch(r"[\d\s:./-]+", c) for c in cells):
            continue
        top, n = Counter(cells).most_common(1)[0]
        for r in rows[1:]:
            if col < len(r) and r[col] == top and (n > 1 or r is rows[1]):
                r[col] = value
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows(rows)
    return out.getvalue()


def streams(blob):
    """The parts of a document: PDF streams or the files in an Office document."""
    yield blob
    if blob[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for info in z.infolist()[:200]:
                if info.file_size < 20_000_000:
                    yield z.read(info)
    if blob[:4] != b"%PDF":
        return
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", blob, re.DOTALL):
        raw = m.group(1)
        forms = [raw]
        try:
            forms.append(base64.a85decode(raw.strip().removesuffix(b"~>")))
        except ValueError:
            pass
        for f in forms:
            try:
                yield zlib.decompress(f)
            except zlib.error:
                continue


def kind(download):
    return download[0].rpartition(".")[2].upper()


def formula_in(blob, value):
    if blob[:4] == b"PK\x03\x04":
        return any(f"<f>{value[1:]}</f>".encode() in s for s in streams(blob))
    try:
        rows = csv.reader(io.StringIO(blob.decode("utf-8-sig")))
        return any(c == value for r in rows for c in r)
    except (UnicodeDecodeError, csv.Error):
        return False


def file_content(scan, paths):
    pixels = base64.b64decode(scan.canary["pixels"])
    ids = ("file-content-image", "file-content-request", "file-content-script", "file-content-crash")
    if not paths:
        for c in (*ids, "upload-active"):
            scan.skip(c, "파일을 올리는 화면이 없음")
        return
    for path in paths[:4]:
        shape = path.split("?")[0]
        name, clean = seeds(scan)[0]
        normal = observe(scan, path, name, clean)
        if not normal["files"]:
            continue
        where = f"화면 {shape} [올린 파일의 값]"
        got = {kind(d) for d in normal["downloads"]}

        def attack(value, path=path, name=name, clean=clean, got=got):
            seen = observe(scan, path, name, poison(clean, value), press=bool(got), shot=True)
            return seen, f"화면 {path}\n{name} 파일의 여러 칸에 넣은 값:\n{value}"

        t = new_token()
        seen, show = attack(f"<img src=x onerror=alert('{t}')>")
        scan.mark("file-content-script", where)
        if any(t in d for d in seen["dialogs"]):
            scan.found("file-content-script", where, "파일을 올리자 값에 넣은 스크립트가 실행되어 "
                       "알림창이 떴습니다.", show, shot=seen["shot"])

        tok = scan.token("file-content-request", where, "파일을 올리자 대상 서버가 값에 적은 주소로 "
                         "요청을 보낸 기록이 남았습니다.", "")
        seen, show = attack(f'<img src="{COLLECTOR}/{tok}"/>')
        scan.pending[tok] = (*scan.pending[tok][:3], show, "")
        scan.mark("file-content-request", where)

        if not got:
            for c in ("file-content-image", "file-content-crash"):
                scan.skip(c, "정상 파일로도 내려받을 결과물이 나오지 않음")
            continue
        seen, show = attack(f'<img src="{scan.canary["image_path"]}" width="9" height="9"/>')
        # only documents can carry a picture
        docs = [d for d in seen["downloads"] if d[1][:4] in (b"%PDF", b"PK\x03\x04")]
        if docs:
            scan.mark("file-content-image", where)
        elif any(d[1][:4] in (b"%PDF", b"PK\x03\x04") for d in normal["downloads"]):
            scan.skip("file-content-image", "공격 파일로는 문서가 만들어지지 않음")
        else:
            scan.skip("file-content-image", "문서 형식의 결과물이 없음")
        if docs:
            for fname, blob in seen["downloads"]:
                if any(pixels in s for s in streams(blob)):
                    scan.found("file-content-image", where, f"내려받은 `{fname}`에 앱 폴더 밖에 둔 "
                               "시험용 그림의 픽셀이 그대로 들어 있습니다.", show, shot=seen["shot"])
                    break

        bad = [attack("a <b") for _ in range(2)]
        scan.mark("file-content-crash", where)
        if not normal["broken"] and all(
                s["broken"] or got - {kind(d) for d in s["downloads"]} for s, _ in bad):
            s, show = bad[0]
            lost = ", ".join(sorted(got - {kind(d) for d in s["downloads"]}))
            scan.found("file-content-crash", where, "정상 파일로는 문제가 없었지만, 값에 `a <b`가 있으면 "
                       + (f"{lost} 파일을 받을 수 없었습니다." if lost else "오류 화면이 나왔습니다."), show,
                       cut(s["text"], "Traceback") if s["broken"] else "", shot=s["shot"])

        value = f"=1+{random.randint(10**6, 10**7)}"
        seen, show = attack(value)
        sheets = [d for d in seen["downloads"] if d[1][:4] == b"PK\x03\x04" or d[0].endswith("csv")]
        if sheets:
            scan.mark("csv-formula", where)
        for fname, blob in sheets:
            if formula_in(blob, value):
                scan.found("csv-formula", where, f"내려받은 `{fname}`에 `{value}`가 수식 그대로 들어 "
                           "있습니다.", show)
                break
    scan.collect()


def upload_active(scan, paths):
    """Upload an HTML file and look for an address where this site serves it as a page."""
    b, me = scan.browser, scan.me()
    for path in paths[:4]:
        t = "rp" + secrets.token_hex(5)
        name, body = f"{t}.html", f"<h1>{t}</h1><script>alert('{t}')</script>"
        page = b.page(me)
        answers, accepted = [], []

        def on_response(r, answers=answers, accepted=accepted):
            if r.request.method in ("POST", "PUT") and "multipart" in (
                    r.request.headers.get("content-type") or ""):
                if r.ok or r.status in (302, 303):
                    accepted.append(r.url)
                try:
                    answers.append(r.text())
                except Error:
                    pass

        page.on("response", on_response)
        try:
            if not b.open(page, path):
                continue
            b.clear(page)
            fill_fields(page)
            for f in page.locator("input[type=file]").all()[:3]:
                f.set_input_files({"name": name, "mimeType": "text/html", "buffer": body.encode()})
            b.quiet(page, 3000)
            if not accepted:
                b.press(page, path)
                b.quiet(page, 3000)
            answers.append(page.content())
        except Error:
            continue
        finally:
            page.context.close()
        where = f"화면 {path.split('?')[0]} [파일]"
        if accepted:
            scan.mark("upload-active", where)
        links = {urljoin(path, x) for text in answers
                 for x in re.findall(r"""["'=(]([^"'\s()<>]*\.html?)\b""", text.replace("\\/", "/"))
                 if not x.startswith(("http:", "https:", "//"))}
        links |= {f"/{d}/{name}" for d in ("uploads", "upload", "files", "media", "static/uploads",
                                           "static", "public/uploads", "public")}
        for link in sorted(links)[:20]:
            if not link.startswith("/"):
                link = "/" + link
            a = scan.client.send("GET", link, me)
            if a.ok and t in a.text and "html" in a.kind and \
                    "attachment" not in a.header("content-disposition"):
                ran, shot = b.script_runs(link, t, me)
                if ran:
                    scan.found("upload-active", where, f"올린 HTML 파일이 `{link}`에서 이 서비스의 "
                               "페이지로 열리고 스크립트가 실행됐습니다.",
                               f"화면 {path}에서 {name} 올리기\nGET {link}", shot=shot)
                break


def run(scan):
    with_files = file_pages(scan, scan.surface.pages)
    # a switch may open the feature that takes the file: attack the file there
    scan.log("브라우저: 숨은 기능 켜기")
    opened = hidden_flags(scan, with_files)
    with_files = file_pages(scan, opened) or with_files
    scan.log("브라우저: 올린 파일의 내용")
    file_content(scan, with_files)
    scan.log("브라우저: 화면 스크립트")
    dom_xss(scan)
    if "write" not in scan.deny:
        scan.log("브라우저: 저장한 값")
        upload_active(scan, with_files)
        show_stored(scan)  # what the boxes above saved
        stored_formula(scan)
