"""ruleproof check | run | retest"""

from __future__ import annotations

import argparse
import functools
import sys
from datetime import datetime
from pathlib import Path

from . import brain
from .box.rpscan.catalog import CHECKS
from .judge import CONFIRMED, UNTESTED
from .report import STATE_KO, summary_json, write_report
from .retest import FIXED, STILL_HELD, compare
from .runner import RunError, check_variables, load_record, run_all
from .sandbox import SandboxError, docker_available
from .scenario import ScenarioError, load_scenarios
from .scope import ScopeError, load_scope


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ruleproof", description="허가받은 대상 하나를 로컬에서 공격해 "
                                "깨지는 규칙을 확인하고, 고친 뒤 다시 확인한다.")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, text in (("check", "범위 파일과 시나리오만 검사 (공격하지 않음)"),
                       ("run", "점검하고 보고서를 만든다"),
                       ("retest", "이전 점검과 같은 공격을 다시 돌려 비교한다")):
        c = sub.add_parser(name, help=text)
        c.add_argument("scope", type=Path, help="scope.yaml")
        c.add_argument("--source", type=Path, help="target.source 대신 쓸 폴더 (고친 복제본 등)")
        if name != "check":
            c.add_argument("--out", type=Path, help="결과 폴더 (기본: runs/<대상>-<시각>)")
            c.add_argument("--jobs", type=int, default=3, help="동시에 돌릴 시나리오 수 (기본 3)")
            c.add_argument("--no-scan", action="store_true", help="직접 쓴 시나리오만 돌린다")
            c.add_argument("--ai", action="store_true", help="AI(Claude)가 코드를 읽고 공격을 짜게 한다. 앱의 코드가 "
                           "Anthropic에 보내지고 사용료가 든다")
            c.add_argument("--ai-dollars", type=float, default=5, help="AI에 쓸 돈의 한도, 달러 (기본 5)")
            c.add_argument("--ai-model", default=brain.MODEL, help=f"쓸 모델 (기본 {brain.MODEL})")
        if name == "retest":
            c.add_argument("--before", type=Path, required=True, help="이전 점검의 결과 폴더")
    return p


def main(argv: list[str] | None = None) -> int:
    """0: nothing broken, 1: a rule is broken or a retest is not clean, 2: could not run."""
    a = _parser().parse_args(argv)
    try:
        scope = load_scope(a.scope, a.source)
        scenarios = load_scenarios(scope.scenarios) if scope.scenarios.is_dir() else []
        if a.cmd == "retest" and (a.before / "ai-scenarios").is_dir():  # play what the AI had found again
            scenarios += load_scenarios(a.before / "ai-scenarios")
        check_variables(scenarios, scope)
        if a.cmd == "check":
            print(f"{scope.name}: 기본 공격 {len(CHECKS)}종, 시나리오 {len(scenarios)}개, 허가 근거: {scope.basis}")
            return 0
        before = load_record(a.before) if a.cmd == "retest" else None
        if before and before["target"] != scope.name:
            raise RunError(f"the earlier result is for {before['target']}, not {scope.name}")
        if not docker_available():
            raise SandboxError("Docker is not running")
        out = a.out or Path("runs") / f"{scope.name}-{datetime.now():%Y%m%d-%H%M%S}"
        if out.exists() and any(out.iterdir()):
            raise RunError(f"{out} already has files; pick another --out")
        ai = None
        if a.ai:
            if a.ai_dollars <= 0:
                raise RunError("--ai-dollars must be more than 0")
            ai = functools.partial(brain.Brain, brain.connect(a.ai_model), money=brain.Money(a.ai_dollars), model=a.ai_model)
        record = run_all(scope, scenarios, out, jobs=a.jobs, auto=not a.no_scan, ai=ai)
    except (brain.BrainError, ScopeError, ScenarioError, SandboxError, RunError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rows = compare(before, record) if before else None
    (out / "report.md").write_text(write_report(record, rows), encoding="utf-8")
    if rows is not None:
        (out / "retest.json").write_text(summary_json(rows), encoding="utf-8")
        for r in rows:
            print(f"  {STATE_KO[r['state']]}: {r['title']}")
    print(f"보고서: {out / 'report.md'}")
    if rows is not None:
        return 0 if all(r["state"] in (FIXED, STILL_HELD) for r in rows) else 1
    if record["scan"] and record["scan"]["findings"]:
        return 1
    verdicts = [r["verdict"] for r in record["results"]]
    if not record["scan"] and not record["ai"] and all(v == UNTESTED for v in verdicts):
        return 2
    return 1 if CONFIRMED in verdicts else 0
