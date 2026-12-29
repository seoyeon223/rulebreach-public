"""정답 목록과 점검 결과를 비교한다: python benchmarks/score.py benchmarks/truth/dvna.yaml runs/dvna/result.json"""

import json
import re
import sys
from collections import defaultdict

import yaml


def everywhere(findings, many=5):
    """Findings of one header or cookie that breaks on many pages: one flaw of the app, not a hole of each page."""
    places = defaultdict(list)
    for n, f in enumerate(findings):
        m = re.search(r"\[(?:header|cookie):[^\]]+\]", f["where"])
        if m:
            places[f["check"], m.group(0)].append(n)
    return {n for group in places.values() if len(group) >= many for n in group}


def score(truth, findings):
    """(찾은 문제, 놓친 문제, 정답에 없는 발견)"""
    found, missed, used = [], [], set()
    shared = everywhere(findings)
    for name, where, checks in truth["holes"]:
        if "sqli-error" in checks:  # seen inside the target instead of in its answers
            checks = [*checks, "sqli-seen"]
        # some apps have one address for everything (/index.php?page=x): the page is in the request then
        hits = [n for n, f in enumerate(findings) if f["check"] in checks
                and (n not in shared or re.search("header|cookie|^\\.$", where))
                and re.search(where, f["where"] + "\n" + f["request"].partition("\n")[0])]
        (found if hits else missed).append(name + (f" ({where})" if where else ""))
        used.update(hits)
    return found, missed, [f for n, f in enumerate(findings) if n not in used]


def thought(data):
    """What the AI proved, in the form of the scan's findings."""
    return [{"check": r["ai"]["kind"], "where": w, "request": w} for r in data.get("results", []) if r.get("ai")
            and r["verdict"] == "confirmed" for w in r["ai"]["requests"][-1:]]


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        truth = yaml.safe_load(f)
    with open(sys.argv[2], encoding="utf-8") as f:
        data = json.load(f)
    found, missed, extra = score(truth, (data.get("scan", data) or {"findings": []})["findings"] + thought(data))
    print(f"{len(found)} / {len(truth['holes'])}")
    if "--count" in sys.argv:
        return
    print("찾음:", *found, sep="\n  ")
    print("놓침:", *missed, sep="\n  ")
    print("정답에 없는 발견 (직접 확인 필요):", *(f"{x['check']} {x['where']}" for x in extra), sep="\n  ")


if __name__ == "__main__":
    main()
