"""Runs in the attacker container: the automatic scan. Job as JSON on stdin; progress lines and
one marked JSON line on stdout."""

import json
import sys
import time
import traceback

sys.path.insert(0, "/box")

MARK = "__RULEPROOF__"
SHARE = {"코드에서 본 곳": 0.2, "인젝션": 0.45, "코드로 읽히는 값": 0.15, "헤더와 쿠키": 0.12,  # of the time the scope file allows
         "스크립트 확인": 0.4, "이어지는 단계": 0.15, "저장한 값": 0.12, "브라우저": 0.27, "안쪽에서 보기": 0.06, "바꾸는 요청을 안쪽에서 보기": 0.06}  # being watched makes some programs very slow
RESTART = "__RULEPROOF_RESTART__"  # asks the host to restart the target


def main():
    from rpscan import (
        access,
        ai,
        business,
        carried,
        config,
        flow,
        fromcode,
        graphql,
        injection,
        interpret,
        jsapi,
        pages,
        params,
        soap,
        tables,
        trust,
        uploads,
    )
    from rpscan.browser import Browsers
    from rpscan.catalog import HOST_CHECKS
    from rpscan.client import Budget, Client
    from rpscan.engine import LOGIN, Scan, make_req
    from rpscan.surface import Surface, find_openapi, from_script

    job = json.loads(sys.stdin.read())
    start = time.time()

    def log(text):
        print(f"[{time.time() - start:5.0f}s] {text}", flush=True)

    client = Client(job["base"], job["max_requests"], job["seconds"], job.get("exclude", ()),
                    replay="dos" not in job.get("deny", []))
    surface, browsers = Surface(), Browsers(job["base"], job.get("exclude", ()))
    scan = Scan(client, surface, browsers, job, log)
    scan.assets = surface.assets
    scan.stored, scan.xss, scan.fields_done, scan.admin_only = {}, [], set(), set()
    client.ask_restart = lambda: print(RESTART, flush=True)
    client.after_restart, client.tell = scan.restarted, log
    scan.hot, scan.from_code, scan.early = set(), {}, set()
    scan.links, scan.slow, scan.unsure = [], [], []
    scan.hint_params = job.get("params", [])[:20]
    stopped = []

    def phase(name, fn, *args):
        if stopped:
            return
        began = time.time()
        if name in SHARE:  # a large target must not use up everything here
            # and what finding the inputs took longer is missing for everybody
            left = client.deadline - began
            scan.until, scan.cut = began + min(SHARE[name] * job["seconds"], left * min(0.6, SHARE[name] * 1.5)), 0
            share = scan.until - began
        try:
            fn(*args)
        except Budget:
            stopped.append(name)
            surface.notes.append(f"요청 수나 시간 한도에 도달해 '{name}' 단계에서 멈춤")
        except Exception:  # noqa: BLE001 - one broken check must not end the scan
            log(f"내부 오류 {name}: {traceback.format_exc()[-1500:]}")
            surface.notes.append(f"'{name}' 단계가 도구 오류로 끝나지 못함")
        if name in SHARE:
            if scan.cut:
                surface.notes.append(f"'{name}' 단계의 몫인 {share:.0f}초가 지나 공격 {scan.cut}개를 "
                                     "건너뜀. 범위 파일의 minutes를 늘리면 모두 보냄")
            scan.until = float("inf")
        log(f"{name}: {time.time() - began:.0f}초, 누적 요청 {client.count}개")

    def slow(what, begun):
        if time.time() - begun > 8:
            log(f"{what}: {time.time() - begun:.0f}초")

    def discover():
        scan.settle()
        browse = time.time()  # a slow target must not use up the time of the attacks here
        scan.browse_until = browse + job["seconds"] * 0.2
        for step in job.get("setup", []):
            r = make_req(step)
            with client.written():
                a = r.send(client)
            surface.notes.append(f"준비 요청 {r.key}: HTTP {a.status}")
        scan.setup_accounts()
        find_openapi(client, surface, scan.me())
        writes = "write" not in scan.deny
        starts = ["/", *job.get("start", [])]
        def read_scripts():
            screens = []
            for asset in sorted(surface.assets - read):
                if asset.split("?")[0].endswith((".js", ".mjs")):
                    read.add(asset)
                    text = scan.asset(asset).text
                    screens += from_script(surface, text)
                    surface.bases |= jsapi.bases(text)
                    for r in jsapi.calls(text):
                        r.body = r.body and {k: v.replace("{base}", job["base"]) if isinstance(v, str) else v
                                             for k, v in r.body.items()}
                        if r.key not in surface.reqs or not surface.reqs[r.key].body:
                            surface.add(r)
            for text in sorted(surface.inline - read):
                read.add(text)
                from_script(surface, text)
                for r in jsapi.calls(text):
                    if r.key not in surface.reqs or not surface.reqs[r.key].body:
                        surface.add(r)
            hashed = any("#/" in p for p in surface.pages)
            starts.extend(p for p in (("/#/" if hashed else "/") + x for x in screens)
                          if p not in starts)

        read = set()
        n = scan.crawl(None, starts, 6 if scan.accounts else job["pages"], writes)
        read_scripts()
        if read and not scan.accounts:
            n += scan.crawl(None, starts[1:], job["pages"], writes)
        if not scan.accounts and writes:
            scan.auto_accounts()
        if scan.accounts:
            a = (scan.users() or scan.accounts)[0]
            forms = sorted({*surface.pages, *starts}, key=lambda p: not LOGIN.search(p))
            if a.learn_ui(client, scan.browser, forms[:3]):
                surface.notes.append("로그인 화면으로 로그인해 로그인 뒤 화면까지 봄")
            seen_by_visitor = set(surface.reqs)
            scan.browse_until = browse + job["seconds"] * 0.35
            n += scan.crawl(scan.me(), starts, job["pages"], writes)
            read_scripts()
            seen_by_user = set(surface.reqs)
            boss = next((a for a in scan.accounts if a.role == "admin"), None)
            if boss and not scan.users():
                scan.admin_only = seen_by_user - seen_by_visitor
            elif boss and boss.get(client):  # what only the administrator's pages use
                if boss.learn_ui(client, scan.browser, forms[:3]):
                    n += scan.crawl(boss.get(client), starts, job["pages"], False)
                scan.admin_only = set(surface.reqs) - seen_by_user
            for r in list(surface.reqs.values()):
                if r.method == "GET" and not r.path_params:
                    surface.learn(r.send(client, scan.me()).json())
            if a.last:
                surface.learn(a.last.json())
        log(f"화면 {n}개를 봄, 요청 {len(surface.reqs)}개")
        if len(surface.pages) < 4 and (hidden := params.doors(scan)):
            surface.notes.append("첫 화면에서 이어지지 않는 화면을 찾음: " + ", ".join(hidden))
            n += scan.crawl(scan.me(), hidden, job["pages"], writes)
            read_scripts()
        if (behind := flow.enter_parts(scan)):  # parts of the program with a login of their own
            log(f"따로 로그인하는 부분 {len(behind)}곳에 들어감: {', '.join(behind)[:200]}")
            inside = {p.split("?")[0].rsplit("/", 1)[0] for p in behind} - {""}  # the rest of the program is as it was
            n += scan.crawl(scan.me(), behind, 40, writes, known={
                p for p in surface.pages if p not in behind and p.split("?")[0].rsplit("/", 1)[0] not in inside})
        if writes:
            who = scan.me()
            room = min(200, job["seconds"] / 5)
            until = min(time.time() + room, max(time.time() + room / 4, browse + job["seconds"] * 0.42))
            dull = 0  # pages in a row whose menus led to nothing new
            for path in [p for p in surface.pages if "?" not in p][:12]:
                if time.time() < until and dull < 2:
                    known = len(surface.reqs), len(surface.pages)
                    # a program whose pages are linked shows most of itself without its menus
                    left = until - time.time()
                    scan.explore(who, path, left if len(surface.pages) < 15 else min(left, room / 4))
                    dull = dull + 1 if known == (len(surface.reqs), len(surface.pages)) else 0
            log(f"메뉴 탐색 끝, 요청 {len(surface.reqs)}개")
            read_scripts()
            if scan.accounts and (new := flow.made(scan, room / 4)):
                surface.notes.append("새로 만든 자료의 화면을 봄: " + ", ".join(new[:6]))
                n += scan.crawl(who, new, 10, writes, known={p for p in surface.pages if p not in new})
                read_scripts()
        if job.get("routes"):
            before = time.time()
            told = fromcode.run(scan, job["routes"], writes)
            fresh = [p for p in told if p not in surface.pages]
            log(f"코드에서 읽은 주소 확인: {time.time() - before:.0f}초, 요청 {len(scan.from_code)}개를 씀")
            scan.browse_until = max(scan.browse_until, min(time.time() + job["seconds"] * 0.08, browse + job["seconds"] * 0.5))
            begun = time.time()
            n += scan.crawl(scan.me(), fresh[:40], 40, writes, known=set(surface.pages))
            slow("코드에서 읽은 화면 보기", begun)
            read_scripts()
        surface.drop_shared()
        if (moved := surface.rebase(client, scan.me())):
            surface.notes.append(f"스크립트에 적힌 주소 {moved}개에 공통으로 붙는 앞부분을 찾음")
        surface.fill_paths()
        for step in job.get("requests", []):  # written by hand: these values are known to work
            surface.put(make_req(step))
        for a in scan.accounts:
            a.at = 0  # clicking around may have broken something: a new login shows it
        begun = time.time()
        guessed = jsapi.infer(client, surface, scan.me(), writes)
        slow("응답 모양으로 요청 짐작", begun)
        if guessed:
            surface.notes.append(f"응답 모양을 보고 요청 {guessed}개를 더 찾음")
        surface.fill_paths()
        graphql.find(client, surface, scan.me())
        operations = soap.find(client, surface, scan.me())
        if operations:
            surface.notes.append(f"SOAP 서비스의 설명서에서 기능 {operations}개를 읽음")
        begun = time.time()
        surface.fill_bodies()
        slow("보낼 값 채우기", begun)
        if (old := surface.older(client, scan.me())):
            surface.notes.append(f"화면이 쓰지 않는 예전 버전의 주소 {old}개를 찾음")
        begun = time.time()
        surface.twins()
        slow("같은 요청 모으기", begun)
        phase("코드에서 본 곳", injection.first, scan)  # before the search for hidden values, which takes long
        begun = time.time()
        params.run(scan)
        slow("숨은 값 찾기", begun)
        surface.twins()
        scan.use_accounts()
        for a in scan.users()[:1]:
            a.widen(client, surface.pages)
        begun = time.time()
        flow.find(scan)
        slow("이어지는 단계 찾기", begun)
        for reqs in (surface.reqs, surface.steps):
            for path in list(reqs):
                if not client.allowed(path.split(" ", 1)[1]):
                    del reqs[path]
        log(f"화면 {n}개, 요청 {len(surface.reqs)}개, 계정 {len(scan.accounts)}개")

    phase("찾기", discover)
    phase("설정", config.run, scan)
    phase("접근 권한", access.read_only, scan)
    phase("공개 키", tables.run, scan)
    phase("토큰", carried.run, scan)
    phase("안쪽에서 보기", scan.inside.run, False)
    phase("인젝션", injection.run, scan)
    phase("코드로 읽히는 값", interpret.run, scan)
    phase("스크립트 확인", injection.verify_reflected, scan)
    phase("이어지는 단계", injection.run_steps, scan)
    phase("헤더와 쿠키", trust.run, scan)
    if "write" not in scan.deny:
        phase("저장한 값", pages.stored_xss, scan)
    phase("브라우저", pages.run, scan)
    phase("파일 올리기", uploads.run, scan)
    phase("AI 기능", ai.run, scan)
    if "write" not in scan.deny:
        phase("업무 규칙", business.run, scan)
        phase("변경 공격", access.writing, scan)
        phase("바꾸는 요청을 안쪽에서 보기", scan.inside.run, True)
        phase("조건을 넓히는 SQL", injection.widen, scan)
        phase("객체 오염", scan.pool, injection.proto_pollution, scan.safe(), 1)
    time.sleep(1)
    scan.collect()
    browsers.drop()
    scan.report_hangs()
    out = scan.report()
    out["checks"] = [c for c in out["checks"] if c["id"] not in HOST_CHECKS]
    if scan.inside.on():
        surface.notes.append("대상 안쪽(SQL 문장, 셸 명령, 연 파일)을 함께 봄. 안쪽까지 닿은 입력: " + scan.inside.count)
    if client.paused:
        surface.notes.append(f"대상이 요청 수를 제한해 모두 {client.paused}초를 기다림. 범위 파일의 minutes를 늘리면 더 많이 확인함")
    again = sum(x.repeated for x in scan.accounts)
    if again:
        surface.notes.append(f"도중에 로그인이 풀려 {again}번 다시 로그인하고 그 요청을 다시 보냄")
    every = {**surface.reqs, **surface.steps}
    out["surface"] = {"pages": surface.pages, "requests": sorted(every), "notes": surface.notes,
                      "inputs": {k: [f"{w}:{n}" for w, n in r.points()] for k, r in sorted(every.items())},
                      "walled": scan.walled,
                      "accounts": [a.name for a in scan.accounts]}
    out["requests_sent"], out["seconds"] = client.count, round(time.time() - start)
    print(MARK + json.dumps(out), flush=True)


main()
