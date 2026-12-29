"""Run every scenario against a fresh copy of the target and keep the evidence."""

from __future__ import annotations

import base64
import json
import re
import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from . import __version__, appcode, brain, hints
from .autoscan import run_scan
from .canary import Canary
from .judge import CONFIRMED, UNTESTED, judge
from .sandbox import COLLECTOR_URL, Sandbox, SandboxError, prepare
from .scenario import BUILTIN_VARS, Scenario, check_path, fill, kept, variables
from .scope import Scope


class RunError(Exception):
    pass


def blocked(s: Scenario, scope: Scope, steps_left: int) -> str:
    """Why this scenario may not run ("" if it may)."""
    denied = sorted(s.effects & scope.deny)
    if denied:
        return f"점검 범위에서 금지한 공격({', '.join(denied)})이라 실행하지 않음"
    if s.step_count > steps_left:
        return "점검 범위에서 정한 단계 수 한도에 도달해 실행하지 않음"
    return ""


def check_variables(scenarios: list[Scenario], scope: Scope) -> None:
    known = set(scope.vars) | BUILTIN_VARS
    for s in scenarios:
        steps = s.control_steps + s.attack_steps
        known_here = known | kept(steps)
        used = variables([s.control_steps, s.control_expect, s.attack_steps, s.attack_reached,
                          s.broken_when])
        if used - known_here:
            raise RunError(f"{s.id}: not set under vars in the scope file: "
                           f"{', '.join(sorted(used - known_here))}")
        who = {x["send"]["as"] for x in steps if "as" in x.get("send", {})}
        if who - {a["name"] for a in scope.accounts}:
            raise RunError(f"{s.id}: not under accounts in the scope file: {', '.join(sorted(who))}")


def _resolved(steps: list[dict], names: dict[str, str], sid: str) -> list[dict]:
    # names kept from an answer are filled in later, inside the sandbox
    out = fill(steps, {**{k: "{{" + k + "}}" for k in kept(steps)}, **names})
    for step in out:
        if "goto" in step:
            check_path(step["goto"], sid)
    return out


def _probes(*conditions: list[dict]) -> list[str]:
    flat = [x for conds in conditions for c in conds for x in (c.get("any") or [c])]
    return sorted({c["visible"] for c in flat if "visible" in c})


def run_scenario(s: Scenario, scope: Scope, images: tuple[str, str], folder: Path) -> dict:
    canary = Canary.new()
    names = {**scope.vars, **canary.values(COLLECTOR_URL)}
    expect, reached, broken = (fill(c, names) for c in
                               (s.control_expect, s.attack_reached, s.broken_when))
    control_steps = _resolved(s.control_steps, names, s.id)
    attack_steps = _resolved(s.attack_steps, names, s.id)
    with Sandbox(scope, images, canary) as box:
        control = box.play(control_steps, _probes(expect, broken))
        attack = box.play(attack_steps, _probes(reached, broken))
    verdict, reason = judge(control, attack, expect, reached, broken, canary)
    if verdict == CONFIRMED and s.proof:
        reason = s.proof
    folder.mkdir(parents=True, exist_ok=True)
    evidence = []
    for label, seen in (("control", control), ("attack", attack)):
        if seen["screenshot"]:
            shot = folder / f"{label}.png"
            shot.write_bytes(base64.b64decode(seen["screenshot"]))
            evidence.append(shot.name)
        if seen["answers"]:
            f = folder / f"{label}-answers.json"
            f.write_text(json.dumps(seen["answers"], ensure_ascii=False, indent=1), encoding="utf-8")
            evidence.append(f.name)
        for n, d in enumerate(seen["downloads"], 1):
            suffix = re.sub(r"[^A-Za-z0-9.]", "", Path(d["name"]).suffix)[:10]
            f = folder / f"{label}-download-{n}{suffix}"
            f.write_bytes(base64.b64decode(d["data"]))
            evidence.append(f.name)
    return {"verdict": verdict, "reason": reason, "steps": attack_steps, "evidence": evidence,
            "errors": {"control": control["error"], "attack": attack["error"]}}


def run_all(scope: Scope, scenarios: list[Scenario], out: Path,
            log: Callable[[str], None] = print, jobs: int = 3, auto: bool = True,
            ai: Callable[..., brain.Brain] | None = None) -> dict:
    """AI makes the part that reads the code with a language model. Without it nothing leaves this computer."""
    check_variables(scenarios, scope)
    started = datetime.now(UTC)
    log("이미지를 준비하는 중 (처음에는 몇 분 걸림)")
    images = prepare(scope)
    # Decide what may run first, in file order, so the step limit does not depend on timing.
    left, reasons = scope.max_steps, []
    for s in scenarios:
        reasons.append(blocked(s, scope, left))
        left -= 0 if reasons[-1] else s.step_count

    def one(s: Scenario, why: str) -> dict:
        empty = {"verdict": UNTESTED, "steps": [], "evidence": [], "errors": {}}
        if why:
            res = {**empty, "reason": why}
        else:
            try:
                res = run_scenario(s, scope, images, out / "evidence" / s.id)
            except SandboxError as exc:
                res = {**empty, "reason": f"실행 환경 오류: {exc}"}
        log(f"  {'!' if res['verdict'] == CONFIRMED else '-'} {s.id}: {res['verdict']}")
        return {"id": s.id, "title": s.title, "rule": s.rule, "category": s.category,
                "severity": s.severity, "impact": s.impact, "fix": s.fix, "digest": s.digest,
                **res}

    scan = thinker = thought = None
    with tempfile.TemporaryDirectory(prefix="ruleproof-code-") as folder:
        code = scope.source
        if code is None and scope.launch.image and (auto or ai):  # the program comes as an image: its code is in there
            code = appcode.extract(scope.launch.image, Path(folder), log)
        told = hints.read(code) if auto or ai else {}
        if auto:
            log("자동 점검")
            scan = run_scan(scope, images, out, log, told)
        if ai:
            log("AI가 코드를 읽고 점검")
            thinker = ai(scope=scope, images=images, code=brain.Code(code), out=out, log=log,
                         run=lambda s, to: run_scenario(s, scope, images, to))
            thought = thinker.work(brain.known(scan, told))
    if scenarios:
        log("직접 쓴 시나리오")
    # Each scenario has its own network, target and browser, so they can run side by side.
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        results = list(pool.map(one, scenarios, reasons))
    results += thinker.results if thinker else []
    record = {
        "version": __version__,
        "target": scope.name,
        "source": str(scope.source or scope.launch.image),
        "authorization": {"owner": scope.owner, "basis": scope.basis,
                          "expires": str(scope.expires) if scope.expires else None},
        "deny": sorted(scope.deny),
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "results": results,
        "scan": scan,
        "ai": thought,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n",
                                     encoding="utf-8")
    return record


def load_record(folder: Path) -> dict:
    file = folder / "result.json" if folder.is_dir() else folder
    try:
        return json.loads(file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RunError(f"cannot read an earlier result from {folder}: {exc}") from exc
