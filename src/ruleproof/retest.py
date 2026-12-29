"""Compare a new run with an earlier one."""

from __future__ import annotations

from .judge import CONFIRMED, HELD

FIXED, REMAINS, NEW, UNKNOWN, STILL_HELD = "fixed", "remains", "new", "unknown", "still-held"


def compare(before: dict, after: dict) -> list[dict]:
    """One row per scenario in either run. "fixed" needs the same attack to be held now."""
    old = {r["id"]: r for r in before["results"]}
    new = {r["id"]: r for r in after["results"]}
    rows = []
    for sid in [*old, *(i for i in new if i not in old)]:
        b, a = old.get(sid), new.get(sid)
        if a is None:
            state, note = UNKNOWN, "이번 점검에 이 시나리오가 없음"
        elif a["verdict"] == CONFIRMED:
            was = b is not None and b["verdict"] == CONFIRMED
            state, note = (REMAINS if was else NEW), a["reason"]
        elif b is not None and b["digest"] != a["digest"]:
            state, note = UNKNOWN, "이전 점검 뒤 시나리오가 바뀌어 비교할 수 없음"
        elif a["verdict"] != HELD:
            state, note = UNKNOWN, a["reason"]
        elif b is not None and b["verdict"] == CONFIRMED:
            state, note = FIXED, a["reason"]
        else:
            state, note = STILL_HELD, a["reason"]
        rows.append({"id": sid, "title": (a or b)["title"], "state": state, "note": note})
    return rows + compare_scans(before.get("scan"), after.get("scan"))


def compare_scans(before: dict | None, after: dict | None) -> list[dict]:
    """One row per problem the automatic scan proved in either run.

    "fixed" needs the same attack on the same place, tested again and refused. A place the new
    scan did not reach stays "unknown", so a broken or missing page never reads as a fix.
    """
    if before is None or after is None:
        rows = (before or after or {}).get("findings", [])
        note = "자동 점검을 두 번 모두 돌리지 않아 비교할 수 없음"
        return [{"id": f"{f['check']} {f['where']}", "title": f["title"], "state": UNKNOWN,
                 "note": note} for f in rows]
    old = {(f["check"], f["where"]): f for f in before["findings"]}
    new = {(f["check"], f["where"]): f for f in after["findings"]}
    tested = {c["id"]: set(c["where"]) for c in after["checks"]}
    out = []
    for key in [*old, *(k for k in new if k not in old)]:
        check, where = key
        if key in new:
            state, note = (REMAINS if key in old else NEW), new[key]["proof"]
        elif where in tested.get(check, ()):
            state, note = FIXED, "같은 곳에 같은 공격을 다시 보냈지만 통하지 않음"
        else:
            state, note = UNKNOWN, "이번에는 이 공격이 같은 곳에 닿지 못함"
        out.append({"id": f"{check} {where}", "title": (new.get(key) or old[key])["title"],
                    "where": where, "state": state, "note": note})
    return out
