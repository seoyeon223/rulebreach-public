"""Korean Markdown report for the owner of the target."""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from .box.rpscan.catalog import CHECKS, GROUPS
from .judge import CONFIRMED, HELD, UNTESTED
from .retest import FIXED, NEW, REMAINS, STILL_HELD, UNKNOWN
from .scenario import SEVERITIES

SEVERITY_KO = {"critical": "심각", "high": "높음", "medium": "보통", "low": "낮음"}
STATE_KO = {FIXED: "고쳐짐", REMAINS: "남아 있음", NEW: "새로 확인됨", UNKNOWN: "판단 못 함",
            STILL_HELD: "계속 지켜짐"}


def _cell(text: str) -> str:
    parts = " ".join(str(text).split()).replace("|", "\\|").split("`")
    # inside `code` a < is already literal
    return "`".join(p if i % 2 and i < len(parts) - 1 else p.replace("<", "&lt;")
                    for i, p in enumerate(parts))


def _when(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M %z")


def _step(step: dict) -> str:
    (kind, arg), = step.items()
    if kind == "goto":
        return f"`{arg}` 주소를 연다."
    if kind == "send":
        path = next(arg[m] for m in ("get", "post", "put", "patch") if m in arg)
        method = next(m for m in ("get", "post", "put", "patch") if m in arg).upper()
        who = f"`{arg['as']}`(으)로 로그인해 " if "as" in arg else ""
        times = f"을 {arg['repeat']}번" if arg.get("repeat", 1) > 1 else "을"
        body = json.dumps(arg.get("json") or arg.get("form") or {}, ensure_ascii=False)
        return f"{who}`{method} {path}` 요청{times} 보낸다." + (
            f" 본문:\n\n   ```text\n   {body[:1500]}\n   ```" if body != "{}" else "")
    if kind == "wait":
        return f"{arg}초 기다린다." if isinstance(arg, int) else "화면이 준비될 때까지 기다린다."
    if kind == "upload":
        return f"`{arg['name']}` 파일을 올린다. 내용:\n\n   ```text\n" + "\n".join(
            f"   {ln}" for ln in arg["content"].rstrip().splitlines()) + "\n   ```"
    if kind == "fill":
        return f"입력란(`{arg['into']}`)에 `{arg['value']}`을 넣는다."
    label = arg if isinstance(arg, str) else arg.get("name") or arg.get("text")
    return f"`{label}` 버튼을 눌러 파일을 내려받는다." if kind == "download" else f"`{label}` 버튼을 누른다."


def _finding(n: int, r: dict) -> list[str]:
    out = [f"### {n}. {r['title']}", "",
           f"- **위험도:** {SEVERITY_KO[r['severity']]}",
           f"- **분류:** {r['category']}",
           f"- **깨진 규칙:** {r['rule']}",
           f"- **확인한 증거:** {r['reason']}",
           f"- **영향:** {r['impact']}",
           f"- **고치는 방법:** {r['fix']}", "", "재현 순서:", ""]
    out += [f"{i}. {_step(s)}" for i, s in enumerate(r["steps"], 1)]
    if r["evidence"]:
        out += ["", "증거 파일: " + ", ".join(
            f"[{e}](evidence/{r['id']}/{e})" for e in r["evidence"])]
    return [*out, ""]


def _scan_finding(n: int, f: dict) -> list[str]:
    c = CHECKS[f["check"]]
    out = [f"### {n}. {f['title']}", "",
           f"- **위험도:** {SEVERITY_KO[f['severity']]}",
           f"- **분류:** {GROUPS[c.group]} ({c.refs})",
           f"- **위치:** `{f['where']}`" + (f" 외 {len(f['more'])}곳" if f["more"] else ""),
           f"- **깨진 규칙:** {c.rule}",
           f"- **확인한 증거:** {f['proof']}",
           f"- **영향:** {c.impact}",
           f"- **고치는 방법:** {c.fix}", ""]
    if f["more"] and f["check"] != "dependency":
        out += ["같은 문제가 있는 다른 위치:", "", *(f"- `{w}`" for w in f["more"][:30]), ""]
    for label, text in (("보낸 요청", f["request"]), ("응답 일부", f["response"])):
        if text.strip():
            fence = "`" * max(3, 1 + max((len(x) for x in re.findall("`+", text)), default=0))
            clean = "".join(ch if ch.isprintable() or ch in "\n\t" else "\ufffd" for ch in text)
            out += [f"{label}:", "", fence + "text", clean.strip(), fence, ""]
    if f["evidence"]:
        out += ["증거 화면: " + ", ".join(f"[{Path(e).name}]({e})" for e in f["evidence"]), ""]
    return out


def grouped(findings: list[dict]) -> list[dict]:
    """One entry per kind of problem and severity, with the other places listed under it.

    All packages are one entry: they are fixed together, and must not bury the rest."""
    out: dict[tuple, dict] = {}
    findings = sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))
    for f in findings:
        packages = f["check"] == "dependency"
        key = (f["check"], "" if packages else f["severity"])
        if key in out:
            out[key]["more"].append(f["where"])
            if packages:
                out[key]["proof"] += "\n  - " + f["proof"]
                out[key]["response"] += "\n" + f["response"]
        elif packages:
            out[key] = {**f, "more": [], "proof": "\n  - " + f["proof"]}
        else:
            out[key] = {**f, "more": []}
    return sorted(out.values(), key=lambda f: SEVERITIES.index(f["severity"]))


def _coverage(scan: dict) -> list[str]:
    s = scan["surface"]
    state = {"confirmed": "문제 확인", "held": "발견 없음", "untested": "시험 못 함"}
    out = ["## 자동 점검 범위", "",
           (f"화면 {len(s['pages'])}개와 요청 {len(s['requests'])}개를 찾아 "
            f"{scan['requests_sent']:,}번 요청했습니다 ({scan['seconds'] // 60}분 "
            f"{scan['seconds'] % 60}초)."), ""]
    out += [f"- {n}" for n in s["notes"]]
    if s.get("walled"):
        out += [("- 정상 요청도 오류나 권한 확인에 막혀 입력값 공격을 판단하지 못한 요청: "
                 + ", ".join(f"`{k}`({v})" for k, v in list(s["walled"].items())[:15])
                 + (f" 외 {len(s['walled']) - 15}개" if len(s["walled"]) > 15 else ""))]
    out += ["", "| 분야 | 공격 | 결과 | 시험한 곳 |", "| --- | --- | --- | --- |"]
    for c in scan["checks"]:
        meta = CHECKS[c["id"]]
        n = str(c["tested"]) if c["tested"] else _cell(c["reason"])
        out.append(f"| {GROUPS[meta.group]} | {_cell(meta.title)} | {state[c['status']]} | {n} |")
    return [*out, "", ("\"발견 없음\"은 이 도구가 보낸 공격이 통하지 않았다는 뜻이며, 안전하다는 보장은 "
                       "아닙니다."), ""]


def _thought(ai: dict, found: int) -> list[str]:
    return ["## AI가 코드를 읽고 한 점검", "",
            (f"`{ai['model']}`이 코드 파일 {ai['files']}개 가운데 필요한 것을 골라 읽고 {ai['tries']}번 시도해 **{found}건을 확인**했습니다. "
            "확인한 문제는 모두 새로 띄운 복사본에서 같은 순서로 다시 통했고, 두 번째 검토도 거쳤습니다. "
            f"통하지 않았거나 검토에서 뺀 것은 {len(ai['dropped'])}건입니다. 사용료는 약 {ai['dollars']:.2f}달러입니다."), "",
            *(f"- {n}" for n in ai["notes"]), *([""] if ai["notes"] else [])]


def write_report(record: dict, comparison: list[dict] | None = None) -> str:
    rs, scan, auth = record["results"], record.get("scan"), record["authorization"]
    broken = [r for r in rs if r["verdict"] == CONFIRMED]
    held = [r for r in rs if r["verdict"] == HELD]
    untested = [r for r in rs if r["verdict"] == UNTESTED]
    auto = grouped(scan["findings"]) if scan else []
    items = [(f["severity"], f["title"], CHECKS[f["check"]].fix, _scan_finding, f) for f in auto]
    items += [(r["severity"], r["title"], r["fix"], _finding, r) for r in broken]
    # what was shown to work comes before packages that are only known to be old
    items.sort(key=lambda x: (SEVERITIES.index(x[0]), x[4].get("check") == "dependency"))
    out = [f"# {record['target']} 취약점 점검 보고서", ""]
    if scan:
        counts = Counter(f["severity"] for f in auto)
        tried = sum(1 for c in scan["checks"] if c["status"] != "untested")
        out += [(f"자동 점검에서 고쳐야 할 문제 **{len(auto)}가지를 확인**했습니다"
                 + (" (" + ", ".join(f"{SEVERITY_KO[s]} {counts[s]}" for s in SEVERITIES if counts[s])
                    + ")" if auto else "")
                 + f". 기본 공격 {len(scan['checks'])}종 가운데 {tried}종을 시험했고, "
                 f"{len(scan['checks']) - tried}종은 해당하는 기능이 없거나 조건이 맞지 않아 시험하지 "
                 "못했습니다."), ""]
    mine = [r for r in rs if not r.get("ai")]
    if mine:
        n = sum(1 for r in mine if r["verdict"] == CONFIRMED)
        out += [(f"직접 쓴 시나리오는 {len(mine)}개를 시험해 {n}개에서 문제를 확인했습니다. "
                 f"{len(held)}개는 막혔고, {len(untested)}개는 시험하지 못했습니다."
                 + (" 자동 점검과 같은 문제가 겹쳐 나올 수 있습니다." if auto and n else "")), ""]
    out += [f"- 점검 시각: {_when(record['started_at'])} ~ {_when(record['finished_at'])}",
            f"- 대상 소유자: {auth['owner']}",
            f"- 허가 근거: {auth['basis']}"
            + (f" ({auth['expires']}까지)" if auth["expires"] else ""),
            f"- 금지한 공격: {', '.join(record['deny']) or '없음'}",
            "- 환경: 인터넷이 차단된 로컬 복제본", ""]
    if record.get("ai"):
        out += _thought(record["ai"], sum(1 for r in broken if r.get("ai")))
    if comparison is not None:
        out += ["## 재점검 결과", "", "| 항목 | 위치 | 결과 | 근거 |", "| --- | --- | --- | --- |"]
        out += [f"| {_cell(c['title'])} | {_cell(c.get('where', '시나리오'))} | {STATE_KO[c['state']]} "
                f"| {_cell(c['note'])} |" for c in comparison]
        out.append("")
    if items:
        out += ["## 먼저 고칠 순서", "", "| 순서 | 문제 | 위험도 | 고치는 방법 |",
                "| --- | --- | --- | --- |"]
        out += [f"| {n} | {_cell(title)} | {SEVERITY_KO[sev]} | {_cell(fix)} |"
                for n, (sev, title, fix, _, _) in enumerate(items, 1)]
        out += ["", "## 확인된 문제", ""]
        for n, (_, _, _, show, item) in enumerate(items, 1):
            out += show(n, item)
    if scan:
        out += _coverage(scan)
    if rs:
        out += ["## 시나리오 시험 범위", "", "| 지켜야 할 규칙 | 결과 | 근거 |", "| --- | --- | --- |"]
        name = {CONFIRMED: "깨짐", HELD: "지켜짐", UNTESTED: "시험 못 함"}
        out += [f"| {_cell(r['rule'])} | {name[r['verdict']]} | {_cell(r['reason'])} |" for r in rs]
        out += ["", ("\"지켜짐\"은 이 시나리오의 공격이 막혔다는 뜻이며, 다른 방법으로도 안전하다는 뜻은 "
                     "아닙니다."), ""]
    out += [("이 보고서에 없는 항목은 시험하지 않았습니다. 특히 메일이나 문자로 이어지는 기능, 실제 결제사를 "
             "거치는 흐름, 이 서비스에만 있는 규칙, 서버와 네트워크 장비 설정은 자동 점검에 들어 있지 않습니다."), ""]
    return "\n".join(out)


def summary_json(comparison: list[dict]) -> str:
    return json.dumps(comparison, ensure_ascii=False, indent=2) + "\n"
