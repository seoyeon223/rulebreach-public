"""Runs in the attacker container: plays one list of steps in a fresh browser.

Reads {"base", "steps", "probes", "timeout"} as JSON on stdin and prints what it saw as one
JSON line. It only reports; the host decides what it means.
"""

import base64
import json
import re
import sys
import time
import urllib.error
import urllib.request

MARK = "__RULEPROOF__"


def wait_http(base, timeout, behind=False):
    """BEHIND: something stands before the target and says 502 or 503 until the target is up."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(base if behind and base.count("/") > 2 else base + "/", timeout=5)
            return True
        except urllib.error.HTTPError as exc:
            if not behind or exc.code not in (502, 503, 504):
                return True  # it answers
            time.sleep(0.5)
        except OSError:
            time.sleep(0.5)
    return False


def locate(page, target):
    if isinstance(target, str):
        return page.locator(target).first
    if "role" in target:
        return page.get_by_role(target["role"], name=target.get("name"), exact=True).first
    return page.get_by_text(target["text"]).first


def play(page, base, step, timeout, downloads):
    (kind, arg), = step.items()
    if kind == "goto":
        page.goto(base + arg, timeout=timeout)
    elif kind == "click":
        locate(page, arg).click(timeout=timeout)
    elif kind == "fill":
        locate(page, arg["into"]).fill(arg["value"], timeout=timeout)
    elif kind == "upload":
        page.locator(arg["into"]).first.set_input_files(
            {"name": arg["name"], "mimeType": arg.get("type", "application/octet-stream"),
             "buffer": arg["content"].encode()}, timeout=timeout)
    elif kind == "wait" and isinstance(arg, int):
        page.wait_for_timeout(min(arg, 30) * 1000)
    elif kind == "wait":
        # any of the listed targets
        targets = arg if isinstance(arg, list) else [arg]
        loc = locate(page, targets[0])
        for t in targets[1:]:
            loc = loc.or_(locate(page, t))
        loc.first.wait_for(state="visible", timeout=timeout)
    elif kind == "download":
        with page.expect_download(timeout=timeout) as info:
            locate(page, arg).click(timeout=timeout)
        with open(info.value.path(), "rb") as f:
            downloads.append({"name": info.value.suggested_filename,
                              "data": base64.b64encode(f.read()).decode()})


def put(x, names):
    """X with the values that earlier steps kept."""
    if isinstance(x, str):
        for k, v in names.items():
            x = x.replace("{{" + k + "}}", str(v))
        return x
    if isinstance(x, dict):
        return {k: put(v, names) for k, v in x.items()}
    return [put(v, names) for v in x] if isinstance(x, list) else x


def send(job, step, names, out):
    """One plain request, without the browser. {"post": path, "json", "as", "repeat", "name", "keep"}"""
    from rpscan.client import Client, Session
    from rpscan.engine import make_account, make_req

    client, session = Client(job["base"], 10_000, 600, replay=False), Session()
    if step.get("as"):
        a = next(a for a in job["accounts"] if a["name"] == step["as"])
        session = make_account(a).start(client)
        if session is None:
            return f"could not log in as {step['as']}"
    req = make_req(put({k: v for k, v in step.items() if k in ("get", "post", "put", "patch", "json", "form", "files", "xml", "page", "renew")},
                       names))
    client.hangup = step.get("hangup") is True
    for _ in range(int(step.get("repeat", 1))):
        r = req.send(client, session, headers=put(step.get("headers") or {}, names))
    out["answers"].append({"name": step.get("name", ""), "status": r.status, "location": r.header("location"), "text": r.text[:20000]})
    for k, path in (step.get("keep") or {}).items():
        if isinstance(path, dict):  # {"find": regex}, in the headers and then the text
            m = re.search(path["find"], "\n".join(f"{k}: {v}" for k, v in r.headers) + "\n\n" + r.text)
            value = m and m.group(1)
        else:
            value = r.json()
            for part in path.split("."):
                value = value.get(part) if isinstance(value, dict) else None
        if value is None:
            return f"the answer has no {path} (HTTP {r.status})"
        names[k] = value
    return "" if r.status else "no answer"


def main():
    job = json.loads(sys.stdin.read())
    if job.get("ready"):
        print(MARK + json.dumps({"ready": wait_http(job["base"], job["ready"], job.get("behind"))}))
        return
    from playwright.sync_api import Error, sync_playwright
    from rpscan.client import AGENT

    out = {"error": "", "failed_step": None, "visible": {}, "text": "", "dialogs": [],
           "downloads": [], "screenshot": "", "answers": []}
    names = {}
    timeout = job["timeout"] * 1000
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox"])
        page = browser.new_context(accept_downloads=True, user_agent=AGENT, locale="ko-KR",
                                   viewport={"width": 1100, "height": 900}).new_page()

        def dialog(d):
            out["dialogs"].append(d.message)
            d.dismiss()

        page.on("dialog", dialog)
        for n, step in enumerate(job["steps"]):
            if "send" in step:
                out["error"] = send(job, step["send"], names, out)
                if out["error"]:
                    out["failed_step"] = n
                    break
                continue
            try:
                play(page, job["base"], put(step, names), timeout, out["downloads"])
            except Error as exc:
                out["error"], out["failed_step"] = str(exc).splitlines()[0], n
                break
        page.wait_for_timeout(500)
        for sel in job["probes"]:
            out["visible"][sel] = page.locator(sel).first.is_visible()
        out["text"] = page.locator("body").inner_text()[:200000]
        if page.url != "about:blank":
            out["screenshot"] = base64.b64encode(page.screenshot(full_page=True)).decode()
        browser.close()
    print(MARK + json.dumps(out))


main()
