"""The browser side: crawl pages, use their buttons, and check whether scripts really run."""

import base64
import json
import os
import random
import re
import signal
import threading
import time
import uuid
from collections import Counter
from html import escape
from pathlib import Path
from urllib.parse import quote, unquote_plus, urlsplit

from playwright.sync_api import Error, sync_playwright

from .client import AGENT
from .surface import (
    AHEAD,
    BACK,
    DANGER,
    FILLED,
    ORDERS,
    PNG,
    STATIC,
    WIPES,
    from_browser_request,
    from_openapi,
    guess,
    read_page,
)

STUCK = 120  # seconds one page may stay open
QUIET = """longest => new Promise(done => {
  let last = Date.now(); const start = last;
  const o = new MutationObserver(() => { last = Date.now(); });
  o.observe(document, {subtree: true, childList: true, characterData: true});
  const app = () => document.querySelector('.stApp, #root:empty, #app:empty, app-root:empty');
  const busy = () => document.querySelector('[data-testid=stStatusWidget], [data-testid=stSkeleton]');
  const t = setInterval(() => {
    const now = Date.now(), need = app() ? 900 : 250;
    if (now - start > longest || (now - last > need && now - start > need && !busy())) {
      clearInterval(t); o.disconnect(); done(1);
    }
  }, 100);
})"""
OVERLAY = "^(dismiss|close( welcome banner)?|accept.*|got it|ok|i agree|닫기|동의.*|확인|me want it!?)$"
CLEAR = """pattern => {
  const re = new RegExp(pattern, 'i'); let n = 0;
  for (const b of [...document.querySelectorAll('button, a[role=button]')].slice(0, 60)) {
    const label = (b.innerText || b.getAttribute('aria-label') || '').trim();
    if (re.test(label) && b.offsetParent) { b.click(); n++; }
  }
  return n;
}"""
LIST = """selector => [...document.querySelectorAll(selector)].slice(0, 300).flatMap(e => {
  const kind = e.tagName.toLowerCase() + (e.type ? ':' + e.type : '');
  if (kind !== 'input:file' && !e.getClientRects().length) return [];
  const label = e.getAttribute('aria-label') || e.getAttribute('name') || e.innerText || '';
  return [[kind, label.trim().slice(0, 60)]];
})"""
# React Native on the web draws its buttons as focusable boxes
ACTIONS = "button, [role=button], input[type=submit], input[type=button], summary, [role=tab], div[tabindex='0']"
OPENERS = ACTIONS + ", a[href='#'], a[href^='javascript:'], a:not([href])"  # links that open a form of their own
OPENS = re.compile(r"\b(add|new|create|edit|write|post|invite|change)\b|추가|새 |만들기|작성|수정|등록|초대", re.IGNORECASE)
DIALOG = "dialog[open], [role=dialog]:visible, .modal:visible"
SUBMIT = re.compile(r"submit|send|search|go$|login|save|run|check|fetch|get |확인|검색|보내|저장|조회", re.IGNORECASE)
CONTROLS = ("input:not([type=hidden]), textarea, select, button, [role=button], [role=tab], "
            "[contenteditable=true]")


def sent_body(request):
    """The body as text; a file in it would make Playwright's own text form fail."""
    return (request.post_data_buffer or b"").decode("utf-8", "replace")


class Browsers:
    """One browser per thread: Playwright objects cannot be shared between threads."""

    def __init__(self, base, exclude=()):
        self.base, self.exclude, self.local = base, tuple(exclude), threading.local()
        self.pressed = Counter()  # buttons that every page repeats are tried on a few pages only

    def get(self):
        if hasattr(self.local, "browser") and not self.local.browser.app.is_connected():
            self.drop()  # it was stopped for being stuck
        if not hasattr(self.local, "browser"):
            self.local.browser = Browser(self.base, self.exclude, self.pressed)
        return self.local.browser

    def drop(self):
        if hasattr(self.local, "browser"):
            try:
                self.local.browser.close()
            finally:
                del self.local.browser


class Browser:
    def __init__(self, base, exclude=(), pressed=None):
        self.base, self.exclude = base, tuple(exclude)
        self.pressed = Counter() if pressed is None else pressed
        self.pw = sync_playwright().start()
        self.mark = f"--ruleproof={uuid.uuid4().hex}"
        self.app = self.pw.chromium.launch(args=["--no-sandbox", self.mark])
        self.since, self.closed = None, threading.Event()
        threading.Thread(target=self.guard, daemon=True).start()

    def guard(self):
        """Some calls to a page have no time limit, so a page that never answers would hold the scan forever."""
        while not self.closed.wait(2):
            if self.since and time.time() - self.since > STUCK:
                self.since = None
                for cmd in Path("/proc").glob("[0-9]*/cmdline"):
                    try:
                        if self.mark.encode() in cmd.read_bytes().split(b"\0"):
                            os.kill(int(cmd.parent.name), signal.SIGKILL)
                    except OSError:
                        continue

    def close(self):
        self.closed.set()
        try:
            self.app.close()
        finally:
            self.pw.stop()

    def page(self, session=None):
        agent = session.headers.get("User-Agent", AGENT) if session else AGENT
        self.since = time.time()
        ctx = self.app.new_context(accept_downloads=True, user_agent=agent, locale="ko-KR",
                                   viewport={"width": 1200, "height": 900})
        ctx.on("close", lambda _: setattr(self, "since", None))
        if session and session.in_pages:
            ctx.set_extra_http_headers(session.headers)
        if session and session.cookies:
            ctx.add_cookies([{"name": k, "value": v, "url": self.base}
                             for k, v in session.cookies.items()])
        if session and (session.storage or session.tab):
            ctx.add_init_script(
                f"if (location.origin === {json.dumps(self.base)}) for (const [box, items] of "
                f"[[localStorage, {json.dumps(session.storage)}], "
                f"[sessionStorage, {json.dumps(session.tab)}]]) "
                "for (const [k, v] of Object.entries(items)) box.setItem(k, v);")
        ctx.add_init_script(WATCH)
        ctx.add_init_script(GUARD)
        if self.exclude:  # the scope file forbids these addresses, for clicks too
            ctx.route(lambda url: url.startswith(self.base) and urlsplit(url).path.startswith(self.exclude),
                      lambda route: route.abort())
        page = ctx.new_page()
        page.set_default_timeout(4000)
        page.dialogs, page.probing = [], False
        page.password = session.password if session and session.password else "Rp-test-1234"

        def dialog(d):
            page.dialogs.append(d.message)
            try:
                d.dismiss()
            except Error:
                pass

        page.on("dialog", dialog)
        page.flying = set()  # calls the page is waiting for
        page.on("request", lambda r: page.flying.add(r) if r.resource_type in ("xhr", "fetch") else 0)
        for done in ("requestfinished", "requestfailed"):
            page.on(done, lambda r: page.flying.discard(r))
        return page

    def open(self, page, path):
        """Open PATH and wait until the page is quiet. False if it did not load."""
        try:
            page.goto(self.base + path, wait_until="domcontentloaded", timeout=15000)
        except Error:
            return False
        self.quiet(page)
        return True

    def quiet(self, page, longest=12000):
        """Wait until the page has stopped changing and has no request open."""
        end = time.time() + longest / 1000
        while True:
            try:
                page.evaluate(QUIET, max(400, int((end - time.time()) * 1000)))
            except Error:
                return  # the page moved on
            if not page.flying or time.time() > end:
                return
            page.wait_for_timeout(50)

    def clear(self, page):
        """Close welcome and cookie boxes that cover the page."""
        try:
            if page.evaluate(CLEAR, OVERLAY):
                self.quiet(page, 3000)
        except Error:
            pass

    def visit(self, surface, path, session=None, press=True):
        """Look at one page and use it. Returns the addresses it leads to, or None if it did not open."""
        page, found = self.page(session), []
        self.listen(page, surface)
        try:
            if not self.open(page, path):
                return None
            here = path.split("#")[0]
            if "#" in path and page.url.startswith(self.base + "/"):  # / leads to /app/, and #/list on it means /app/#/list
                here = page.url[len(self.base):].split("#")[0]
            if page.url.split("#")[0] == self.base + here + "/":  # a form without an address goes to where we are now
                here += "/"
                surface.slashed.add(path)
            self.clear(page)
            found += read_page(surface, self.base, here, page.content())
            if path not in surface.pages:
                surface.pages.append(path)
            if press:
                self.press(page, path)
                found += read_page(surface, self.base, here, page.content())
                if page.url.startswith(self.base + "/"):
                    found.append(page.url[len(self.base):])
        except Error:
            pass
        finally:
            page.context.close()
        return found

    def listen(self, page, surface):
        """Remember every call the page makes and the values in the answers."""
        def on_form(_source, form):
            method, url, parts = form
            if page.probing or not url.startswith(self.base + "/"):
                return
            surface.add_url(method.upper(), url, {k: v for k, v in parts if v is not None}, "multipart",
                            source="request", files={k: ("rp.png", "image/png", PNG) for k, v in parts if v is None})

        def on_request(r):
            if page.probing:
                return
            if r.url.startswith(self.base + "/") and STATIC.search(urlsplit(r.url).path):
                surface.assets.add(r.url[len(self.base):])
            if r.resource_type in ("xhr", "fetch", "document"):
                from_browser_request(surface, self.base, r.method, r.url, sent_body(r),
                                     r.headers.get("content-type", ""), r.headers)

        def on_response(r):
            if "json" in (r.headers.get("content-type") or "") and r.url.startswith(self.base):
                try:
                    said = r.json()
                    if isinstance(said, dict) and isinstance(said.get("paths"), dict) and ("swagger" in said or "openapi" in said):
                        from_openapi(said, surface)  # the page is the manual of an API
                    surface.learn(said)
                except (Error, ValueError):
                    pass

        page.expose_binding("__rpform", on_form)
        page.on("request", on_request)
        page.on("response", on_response)

    def login(self, path, values, session):
        """Log in through the form at PATH, and keep what the page stores for later visits."""
        page = self.page()
        try:
            if not self.open(page, path):
                return False
            self.clear(page)
            secret = page.locator("input[type=password]").first
            if not secret.is_visible():
                return False
            names = page.locator("input[type=email], input[type=text], input:not([type])").all()
            who = next((f for f in names if f.is_visible() and re.search(
                r"mail|user|login|id|name|아이디", " ".join(
                    f.get_attribute(a) or "" for a in ("name", "id", "aria-label", "placeholder",
                                                      "autocomplete")), re.IGNORECASE)), None)
            if who is None:
                return False
            who.fill(values[0], timeout=1500)
            secret.fill(values[1], timeout=1500)
            secret.press("Enter")
            page.wait_for_timeout(300)
            self.quiet(page, 6000)
            if page.locator("input[type=password]").count() and secret.is_visible():
                return False
            session.storage, session.tab = page.evaluate(
                "() => [{...localStorage}, {...sessionStorage}]")
            session.cookies.update({c["name"]: c["value"] for c in page.context.cookies()})
            return True
        except Error:
            return False
        finally:
            page.context.close()

    def press(self, page, path, limit=12, fill=True):
        """Fill the visible fields and press the visible buttons, so the page makes its calls."""
        (fill_fields if fill else fill_secrets)(page)
        done, first, opened = set(), None, ""
        for i in range(limit):
            try:
                todo = [(n, x, turn, same) for n, x, turn, link, same in page.evaluate(PRESSABLE, OPENERS)
                        if x not in done and (opened, x) not in done and not DANGER.search(x) and (not link or turn < 0 or OPENS.search(x))
                        and (turn < 1 or not same or self.pressed[same] < 3)]
                first = first or {x for _, x, *_ in todo}
                if not {x for _, x, *_ in todo} & first and first - done and urlsplit(page.url).path != path.split("?")[0]:
                    self.open(page, path)  # that button led away, and there is more to use here
                    (fill_fields if fill else fill_secrets)(page)
                    first -= done
                    continue
                if not todo:
                    return
                # the search box above every page comes after its own form
                n, label, turn, same = min(todo, key=lambda t: (t[2], not OPENS.search(t[1])))
                self.pressed[same] += 1
                in_box = turn < 0  # "Save" of one small window is not that of another
                done.add((opened, label) if in_box else label)
                opened = opened if in_box else label
                page.locator(OPENERS).nth(n).click(timeout=800)
                page.wait_for_timeout(60)
                self.quiet(page, 1500)
                if urlsplit(page.url).netloc != urlsplit(self.base).netloc:
                    self.open(page, path)
                elif fill and (i % 3 == 2 or page.locator(DIALOG).count()):
                    fill_fields(page)
            except Error:
                continue

    def explore(self, surface, path, chain, session=None, seconds=15):
        """Click through CHAIN, a list of labels, then use what the last click opened. If that is a
        menu of its own, return a longer chain for each entry, to be followed one by one."""
        page, end, times, used = self.page(session), time.time() + seconds, {}, {}
        self.listen(page, surface)
        old = set()  # entries that were there anyway: the first menu, and neighbours of what we chose

        def fresh():
            return [(n, x, kind) for n, x, kind in page.evaluate(MENU)
                    if x not in old and not DANGER.search(x)]

        def submenu(chain):
            labels = list(dict.fromkeys(x for _, x, _ in fresh()))
            return [[*chain, x] for x in labels] if len(labels) > 5 and len(chain) < 5 else []

        try:
            if not self.open(page, path):
                return []
            self.clear(page)
            for i, label in enumerate(chain):
                now = [e for e in page.evaluate(MENU) if e[1] not in old]
                hit = next((e for e in now if e[1] == label), None)
                if hit is None:
                    return []
                old |= {x for _, x, kind in now if i == 0 or kind == hit[2]}
                self.press_one(page, hit[0])
            more = submenu(chain)
            while time.time() < end:
                read_page(surface, self.base, path.split("#")[0], page.content())
                fill_fields(page)
                # a "Submit" is pressed first on every new form; the rest of a menu gets its own visit
                todo = [(n, x) for n, x, _ in fresh()
                        if times.get(x, 0) < (4 if SUBMIT.search(x) else 0 if more else 2)]
                if not todo:
                    break
                n, label = min(todo, key=lambda t: (not SUBMIT.search(t[1]), times.get(t[1], 0)))
                times[label], used[label] = times.get(label, 0) + 1, n
                self.press_one(page, n)
                if urlsplit(page.url).netloc != urlsplit(self.base).netloc:
                    break
                if not more:
                    more = submenu([*chain, label])
            if times and time.time() < end + 5:
                self.type_scripts(page, surface, path, chain, list(used.values()))
            return more
        except Error:
            return []
        finally:
            page.context.close()

    def type_scripts(self, page, surface, path, chain, pressed):
        """Type a script into the boxes of the page as it stands now, and use its buttons again."""
        boxes = [f for f in page.locator(BOXES).all()[:8] if f.is_visible() and f.is_editable()]
        if not boxes:
            return
        page.probing, calls = True, []
        page.on("request", lambda r: calls.append(r) if r.resource_type in ("xhr", "fetch") else 0)
        names = ", ".join(f.get_attribute("name") or f.get_attribute("id") or f.get_attribute("placeholder")
                          or "이름 없음" for f in boxes)
        for shape in TYPED:
            token = "rpx" + str(random.randint(10**8, 10**9))
            value = shape.format(t=token)
            show = f"화면 {path}에서 {' > '.join(chain)} 누르기\n입력칸 값: {value}"
            for f in boxes:
                if f.is_visible() and f.is_editable():
                    f.fill(value, timeout=600)
            calls.clear()
            for n in pressed[:4]:
                self.press_one(page, n)
            # name the call that carried it, so the same box in many menus is one place
            sent = next((c for c in calls if token in unquote_plus(c.url) + sent_body(c)), None)
            at = f"{sent.method} {urlsplit(sent.url).path}" if sent else f"화면 {path.split('?')[0]}"
            where = f"{at} [입력칸 {names[:80]}]"
            surface.typed[token] = (where, show)
            if any(token in d for d in page.dialogs):
                surface.ran.append((where, show, self.shot(page)))
                return

    def travel(self, path, session=None, seconds=30, clicks=14):
        """Go on like a customer who wants to finish: fill in the page, press what leads on, again and again.
        Returns what was sent on the way, in order: (method, address, content type, headers, body, answer)."""
        page, sent, used, end = self.page(session), [], {}, time.time() + seconds
        passed = set()

        def on_response(r):
            q = r.request
            if not r.url.startswith(self.base + "/") or q.resource_type not in ("xhr", "fetch", "document") \
                    or q.method == "GET" and q.resource_type != "document":
                return
            try:
                text = "" if r.status in range(300, 400) else r.text()
            except Error:
                text = ""
            sent.append((q.method, r.url[len(self.base):], q.headers.get("content-type", ""), q.headers, sent_body(q), text))

        page.on("response", on_response)
        try:
            if not self.open(page, path):
                return []
            self.clear(page)
            for _ in range(clicks):
                if time.time() > end:
                    break
                fill_fields(page)
                here = urlsplit(page.url).path
                todo = []
                for n, label, href, side, script in page.evaluate(ONWARD):
                    place = next((i for i, x in enumerate(AHEAD) if x.search(label) or href and x.search(href)), None)
                    again = any(x in script + " " + href for x in passed)  # a way back
                    if place is None or side == 2 or again or DANGER.search(label + " " + href) or BACK.search(label) or used.get((here, label, href)):
                        continue
                    todo.append((place, side, int(n), label, href))
                if not todo:
                    break
                _, _, n, label, href = min(todo)
                used[here, label, href] = True
                passed.add(here)
                self.press_one(page, n)
                self.quiet(page, 3000)
                if not page.url.startswith(self.base + "/"):
                    break
            return sent
        except Error:
            return sent
        finally:
            page.context.close()

    def talk(self, path, words, session=None, see=""):
        """Say WORDS in the chat box of a page. Returns the requests that carried them, with .ran (a
        dialog showed SEE) and .shot."""
        page, sent = self.page(session), Talk()

        def on_request(r):
            body = sent_body(r)
            if r.url.startswith(self.base + "/") and words in unquote_plus(r.url) + body:
                sent.append((r.method, r.url[len(self.base):], r.headers.get("content-type", ""), body))

        page.on("request", on_request)
        try:
            if not self.open(page, path):
                return sent
            self.clear(page)
            for _ in range(2):
                box = next((f for f in reversed(page.locator(CHAT_BOX).all()[-12:])
                            if f.is_visible() and f.is_editable()), None)
                if box is not None:
                    break
                opener = next((e for e in page.locator("button, [role=button], a, div[class*=chat], div[class*=bot]").all()[:120]
                               if e.is_visible() and CHAT_OPEN.search(" ".join(filter(None, (
                                   e.get_attribute("aria-label"), e.get_attribute("class"), e.get_attribute("id"),
                                   e.inner_text(timeout=300)[:60]))))), None)
                if opener is None:
                    return sent
                opener.click(timeout=1000)
                self.quiet(page, 2000)
            else:
                return sent
            sent.at = page.url.removeprefix(self.base).split("?")[0]
            box.fill(words, timeout=1000)
            box.press("Enter")
            self.quiet(page, 3000)
            if not sent:
                button = box.locator("xpath=following::button[not(@disabled)][1]")
                if button.count() and button.first.is_visible():
                    button.first.click(timeout=1000)
            self.quiet(page, 8000)
            if see:
                page.wait_for_timeout(500)
                link = page.locator("a[href^='javascript:']")
                if link.count() and see in (link.last.get_attribute("href") or ""):
                    link.last.click(timeout=800)
                    page.wait_for_timeout(200)
                sent.ran = any(see in d for d in page.dialogs)
                sent.shot = self.shot(page)
        except Error:
            pass
        finally:
            page.context.close()
        return sent

    def press_one(self, page, n):
        page.evaluate("n => { const e = document.querySelector(`[data-rpn='${n}']`);"
                      "if (e) { e.dataset.rpdone = 1; e.click(); } }", n)
        page.wait_for_timeout(60)
        self.quiet(page, 1500)

    def menu(self, path, session=None):
        page = self.page(session)
        try:
            if not self.open(page, path):
                return []
            self.clear(page)
            return list(dict.fromkeys(x for _, x, _ in page.evaluate(MENU) if not DANGER.search(x)))
        except Error:
            return []
        finally:
            page.context.close()

    def controls(self, page):
        """What a visitor can use on the page: a set of (kind, label)."""
        try:
            return {(k, re.sub(r"\d+", "0", label)) for k, label in page.evaluate(LIST, CONTROLS)}
        except Error:
            return set()

    def script_runs(self, path, token, session=None, click=False, referer=""):
        """(True, screenshot) if opening PATH shows a dialog that carries TOKEN. CLICK: after a click on the link with it."""
        page = self.page(session)
        try:
            if referer:
                page.set_extra_http_headers({"Referer": self.base + referer})
            self.open(page, path)
            if click:
                page.locator(f"a[href*='{token}']").first.click(timeout=2000)
                self.quiet(page, 2000)
            ran = any(token in d for d in page.dialogs)
            return ran, self.shot(page) if ran else ""
        except Error:  # the link is not there
            return False, ""
        finally:
            page.context.close()

    def form_runs(self, r, values, token, session=None, home=False):
        """The same for a POST form, sent the way a page on another site would. HOME: from this site."""
        page = self.page(session)
        try:
            action = self.base + r.build()[1]
            fields = "".join(f'<input name="{escape(str(k))}" value="{escape(str(v))}">'
                             for k, v in values.items())
            if home:
                page.goto(self.base + "/robots.txt", wait_until="domcontentloaded", timeout=15000)
            page.set_content(f'<form method="post" action="{escape(action)}">{fields}</form>')
            with page.expect_navigation(wait_until="domcontentloaded", timeout=15000):
                page.evaluate("HTMLFormElement.prototype.submit.call(document.forms[0])")  # a field may be named submit
            self.quiet(page)
            ran = any(token in d for d in page.dialogs)
            return ran, self.shot(page) if ran else ""
        except Error:
            return False, ""
        finally:
            page.context.close()

    def shot(self, page):
        try:
            return base64.b64encode(page.screenshot(timeout=5000)).decode()
        except Error:
            return ""


class Talk(list):
    """Requests that carried what we said."""

    ran, shot, at = False, "", ""  # AT: the page the chat box is on


ONWARD = """() => [...document.querySelectorAll('a, button, [role=button], input[type=submit], input[type=button]')]
  .filter(e => e.getClientRects().length && !e.disabled).slice(0, 300).map(e => {
    if (!e.dataset.rpn) e.dataset.rpn = String(window.__rpn = (window.__rpn || 0) + 1);
    return [e.dataset.rpn, (e.innerText || e.value || e.getAttribute('aria-label') || '').trim().replace(/\\s+/g, ' ').slice(0, 60),
            e.getAttribute('href') || '', /left|back|prev/i.test(e.innerHTML + e.className) ? 2
              : /primary|success|next|right|submit/i.test(e.innerHTML + e.className + e.type) ? 0 : 1,
            e.getAttribute('onclick') || '']; })"""
CHAT_BOX = ("textarea, input[type=text], input[type=search], input:not([type]), [contenteditable=true], "
            "[role=textbox]")
CHAT_OPEN = re.compile(r"chat|assist|\bbot\b|support|\bask\b|\bai\b|챗|상담|도우미|물어|질문", re.IGNORECASE)
# remember which boxes react to a click
WATCH = """(() => { const add = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, ...rest) {
    if (type === 'click' && this instanceof Element) this.__rpclick = true;
    return add.call(this, type, ...rest); };
  // the browser does not show us bodies with files in them
  const note = (method, url, body) => { if (body instanceof FormData && window.__rpform) {
    const parts = [...body.entries()].map(([k, v]) => [k, v instanceof File ? null : String(v)]);
    window.__rpform([method, new URL(url, location.href).href, parts]); } };
  const open = XMLHttpRequest.prototype.open, send = XMLHttpRequest.prototype.send, call = window.fetch;
  XMLHttpRequest.prototype.open = function (m, u, ...rest) { this.__rp = [m, u]; return open.call(this, m, u, ...rest); };
  XMLHttpRequest.prototype.send = function (body) { try { note(...this.__rp, body); } catch {} return send.call(this, body); };
  window.fetch = function (u, o) { try { note((o || {}).method || 'GET', u.url || u, (o || {}).body); } catch {}
    return call.apply(this, arguments); }; })()"""
# menus are often plain boxes with a hand cursor; keep the innermost one
MENU = """() => { const out = [], kind = e => e ? e.tagName + '.' + (e.classList[0] || '') : '';
  for (const e of document.querySelectorAll('a, button, li, div, span, td, summary, [role], [onclick]')) {
    if (out.length > 150 || !e.getClientRects().length || e.disabled) continue;
    const own = e.matches('button, [role=button], [role=tab], [role=menuitem], [onclick], summary, [tabindex="0"]')
      || e.__rpclick || !!e.onclick;
    if (!own && getComputedStyle(e).cursor !== 'pointer') continue;
    if (!own && e.parentElement && !e.matches('a') && getComputedStyle(e.parentElement).cursor === 'pointer') continue;
    if (e.matches('a[href]') && !/^(#|javascript:)/.test(e.getAttribute('href'))) continue;
    const label = (e.innerText || e.getAttribute('aria-label') || e.value || '').trim().replace(/\\s+/g, ' ').slice(0, 80);
    if (!label || label.length > 60) continue;
    if (!e.dataset.rpn) e.dataset.rpn = String(window.__rpn = (window.__rpn || 0) + 1);
    if (!e.dataset.rpdone) out.push([e.dataset.rpn, label, kind(e) + '<' + kind(e.parentElement)]);
  } return out; }"""
BOXES = "input[type=text], input[type=search], input[type=url], input:not([type]), textarea"
TYPED = ("<img src=x onerror=alert('{t}')>", "x\" onerror=\"alert('{t}')", "x onerror=alert('{t}')")
PRESSABLE = """selector => [...document.querySelectorAll(selector)].flatMap((e, i) => {
  if (!e.getClientRects().length || e.disabled) return [];
  const label = (e.innerText || e.getAttribute('aria-label') || e.value || '').trim().replace(/\\s+/g, ' ');
  const form = e.closest('form'), send = e.matches('[type=submit], button:not([type])');
  const boxes = form && send ? [...form.querySelectorAll('input:not([type=hidden]):not([type=submit]), textarea, select')]
    .filter(x => x.getClientRects().length).length + 2 * form.querySelectorAll('textarea').length : 0;
  const first = /^(\\s*|×.*|x|close|no|닫기)$/i.test(label) ? 2 : e.closest('dialog, [role=dialog], .modal') ? -1 : boxes > 1 ? 0 : 1;
  return [[i, label.slice(0, 80), first, e.matches('a'), e.closest('nav, header, footer, [class*=nav], [class*=header]') ? [label, e.id, e.className, form ? form.getAttribute("action") && form.action || location.pathname : ''].join('|') : '']];
})"""


HARMLESS = """(e, wipes) => [...e.options].findIndex((o, i) => i && !o.disabled
  && !new RegExp(wipes, 'i').test(o.text + ' ' + o.value))"""
# a group that has its choice keeps it, and nobody ticks "disabled" or "delete"
FREE = """(e, wipes) => !new RegExp(wipes, 'i').test([e.name, e.value, ...[...e.labels || []].map(x => x.textContent)].join(' '))
  && (e.type !== 'radio' || !e.name || ![...document.getElementsByName(e.name)].some(x => x.checked && x.form === e.form))"""
# Whatever sends a form, a click, a key or a script, this stops one that deletes
GUARD = """(([wipes, orders]) => {
  const bad = new RegExp(wipes, 'i'), order = new RegExp(orders, 'i'), send = HTMLFormElement.prototype.submit;
  const deletes = (form, by) => {
    const get = (e, k) => Element.prototype.getAttribute.call(e, k);  // a field may be called "action"
    const said = [by && get(by, 'formaction') || get(form, 'action') || location.pathname + location.search,
                  by ? [by.name, by.value, by.textContent].join(' ') : ''];
    for (const [name, value] of new FormData(form))
      if (typeof value === 'string' && order.test(name)) said.push(value);
    for (const s of Element.prototype.querySelectorAll.call(form, 'select'))
      if (order.test(s.name) && s.selectedOptions[0]) said.push(s.selectedOptions[0].text);
    return said.some(x => bad.test(x)); };
  addEventListener('submit', e => { if (deletes(e.target, e.submitter)) {
    e.preventDefault(); e.stopImmediatePropagation(); } }, true);
  HTMLFormElement.prototype.submit = function () { if (!deletes(this)) send.call(this); };
})(""" + json.dumps([WIPES, ORDERS]) + ")"


def fill_secrets(page):
    """An empty "change password" form would set an empty password."""
    for f in page.locator("input[type=password]").all()[:6]:
        try:
            if f.is_visible() and not f.input_value(timeout=600):
                f.fill(page.password, timeout=600)
        except Error:
            continue


# On the page of our own account, another choice here would take away its rights, its login or the language we read
OWN = re.compile(r"(?i)role|permission|privilege|lang|locale|(disable|remote|ldap|sso|otp|2fa|two_?factor).{0,20}(login|user|auth)?$")


def fill_fields(page, value=None):
    for f in page.locator("input, textarea").all()[:25]:
        try:
            if not f.is_visible() or not f.is_editable():
                continue
            kind = (f.get_attribute("type") or "text").lower()
            if kind in ("checkbox", "radio", "submit", "button", "file", "hidden", "range", "color"):
                continue
            if value is None and f.input_value(timeout=600):  # the page filled it in
                for kind in ("input", "keyup"):  # but it may send only what somebody has touched
                    f.dispatch_event(kind, timeout=600)
                continue
            long = kind == "text" and f.evaluate("e => e.tagName === 'TEXTAREA' || e.minLength > 6")
            v = value or {"email": "rp@example.com", "number": "1", "password": page.password,
                          "date": "2026-01-01", 
                          "url": "http://example.com/"}.get(kind) or str(guess(
                              f.get_attribute("name") or f.get_attribute("id") or "", kind))
            if long and v == FILLED:
                v = " ".join([FILLED] * 4)  # a message of six letters is refused by many forms
            f.fill(v, timeout=600)
            f.dispatch_event("keyup", timeout=600)  # filling does not press keys, and some pages wait for one
        except Error:
            continue
    for f in page.locator("input[type=file]").all()[:3]:
        try:
            wanted = (f.get_attribute("accept") or "").lower()
            if value is None and (not wanted or "image" in wanted or "png" in wanted):
                f.set_input_files({"name": "rp.png", "mimeType": "image/png", "buffer": PNG}, timeout=600)
        except Error:
            continue
    for f in page.locator("input[type=checkbox], input[type=radio], select").all()[:8]:
        try:  # many forms stay locked until something is chosen
            if OWN.search(f.get_attribute("name") or "") and f.evaluate("e => e.type.startsWith('select') ? e.value : e.type"):
                continue
            if f.is_visible() and f.evaluate("e => e.tagName === 'SELECT'"):
                n = f.evaluate(HARMLESS, WIPES)
                if n > 0:
                    f.select_option(index=n, timeout=400)
            elif f.is_visible() and not f.is_checked() and f.evaluate(FREE, WIPES):
                f.check(timeout=400)
        except Error:
            continue


def with_param(path, name, value):
    base, _, frag = path.partition("#")
    if frag and "?" in frag:  # a single-page app keeps its parameters after the #
        return f"{base}#{_set(frag, name, value)}"
    return _set(base, name, value) + (f"#{frag}" if frag else "")


def _set(path, name, value):
    head, _, query = path.partition("?")
    parts = [p for p in query.split("&") if p and p.split("=")[0] != name]
    return head + "?" + "&".join([*parts, f"{quote(name)}={quote(value, safe='/=:')}"])
