"""Decide a scenario's verdict from what the browser saw. No model is asked."""

from __future__ import annotations

import base64

from .canary import Canary

CONFIRMED = "confirmed"
HELD = "held"
UNTESTED = "untested"


def met(cond: dict, seen: dict, canary: Canary) -> bool:
    (kind, arg), = cond.items()
    if kind == "any":
        return any(met(c, seen, canary) for c in arg)
    if kind == "visible":
        return bool(seen["visible"].get(arg))
    if kind == "text":
        return arg in seen["text"]
    if kind == "answer":
        got = [a for a in seen["answers"] if arg.get("of") in (None, a["name"])][-1:]
        want = arg.get("status")
        return any((want is None or a["status"] in (want if isinstance(want, list) else [want]))
                   and arg.get("text", "") in a["text"] for a in got)
    if kind == "dialog":
        return any(arg in d for d in seen["dialogs"])
    if kind == "downloaded":
        return any(d["name"].endswith(arg) for d in seen["downloads"])
    if kind == "canary_image":
        return any(canary.image_in(base64.b64decode(d["data"])) for d in seen["downloads"])
    if kind == "collector_hit":
        return any(canary.token in h for h in seen["collector"])
    raise ValueError(kind)


def describe(cond: dict) -> str:
    (kind, arg), = cond.items()
    if kind == "any":
        return " 또는 ".join(describe(c) for c in arg)
    if kind == "answer":
        want = [f"상태 {arg['status']}"] if "status" in arg else []
        want += [f"문구 `{arg['text']}`"] if "text" in arg else []
        return (f"`{arg['of']}` " if "of" in arg else "") + f"응답이 {', '.join(want)}임"
    return {
        "visible": f"화면에 `{arg}` 요소가 나타남",
        "text": f"화면에 \"{arg}\" 문구가 나타남",
        "downloaded": f"{arg} 파일을 내려받음",
        "dialog": "넣은 스크립트가 브라우저에서 실행됨",
        "canary_image": "내려받은 파일 안에 서버에 심어 둔 표식 이미지가 들어 있음",
        "collector_hit": "서버가 공격자가 정한 주소로 요청을 보냄",
    }[kind]


def judge(control: dict, attack: dict, expect: list[dict], reached: list[dict],
          broken_when: list[dict], canary: Canary) -> tuple[str, str]:
    """(verdict, reason in Korean).

    A held verdict needs proof that the attack got as far as the check: an app that is down
    or a changed page must never read as fixed.
    """
    missing = [c for c in expect if not met(c, control, canary)]
    if missing:
        why = f" ({control['error']})" if control["error"] else ""
        return UNTESTED, f"정상 사용이 기대대로 동작하지 않음: {describe(missing[0])} 조건 불충족{why}"
    if any(met(c, control, canary) for c in broken_when):
        return UNTESTED, "정상 사용에서도 같은 결과가 나와 공격의 효과를 구분할 수 없음"
    hits = [c for c in broken_when if met(c, attack, canary)]
    if hits:
        return CONFIRMED, "; ".join(describe(c) for c in hits)
    short = [c for c in reached if not met(c, attack, canary)]
    if not short:
        return HELD, "공격이 해당 기능까지 도달했지만 규칙이 지켜짐"
    why = f" ({attack['error']})" if attack["error"] else ""
    return UNTESTED, f"공격이 해당 기능까지 도달하지 못함: {describe(short[0])} 조건 불충족{why}"
