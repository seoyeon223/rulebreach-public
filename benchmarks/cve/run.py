"""실제 CVE 시험지를 돌린다.

python benchmarks/cve/run.py prove [앱...]   시나리오로 문제가 취약한 버전에만 있는지 확인
python benchmarks/cve/run.py scan [앱...]    취약한 버전을 자동 점검
python benchmarks/cve/run.py scan --fixed    고친 버전을 자동 점검 (정답이 나오면 잘못된 경고)

결과는 runs/cve/<prove|scan>/<앱>-<vulnerable|fixed>에 남고, 이미 있으면 건너뛴다.
"""

import argparse
import functools
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import yaml

from ruleproof import brain
from ruleproof.runner import RunError, run_all
from ruleproof.sandbox import SandboxError
from ruleproof.scenario import load_scenarios
from ruleproof.scope import load_scope

HERE = Path(__file__).parent


def one(app: str, fixed: bool, auto: bool, out: Path, ai=None) -> str:
    where = f"{app}-{'fixed' if fixed else 'vulnerable'}"
    if (out / where / "result.json").exists():
        return f"{where}: 이미 있음"
    file = HERE / app / "scope.yaml"
    scope = load_scope(file)
    if fixed:
        image = yaml.safe_load(file.read_text(encoding="utf-8"))["fixed"]
        scope = replace(scope, launch=replace(scope.launch, image=image))
    out.mkdir(parents=True, exist_ok=True)
    try:
        with open(out / f"{where}.log", "w", encoding="utf-8", buffering=1) as log:
            record = run_all(scope, [] if auto else load_scenarios(scope.scenarios), out / where,
                             log=lambda line: print(line, file=log), jobs=1, auto=auto, ai=ai and functools.partial(ai, money=brain.Money(5)))
    except (RunError, SandboxError) as exc:  # one app that does not start must not stop the others
        return f"{where}: 돌리지 못함: {exc}"
    if auto:
        return f"{where}: 발견 {len(record['scan']['findings'])}건"
    return f"{where}: " + ", ".join(f"{r['verdict']} {r.get('reason') or ''}".strip() for r in record["results"])


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("what", choices=["prove", "scan"])
    p.add_argument("apps", nargs="*")
    p.add_argument("--fixed", action="store_true")
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--ai", action="store_true", help="AI도 함께. 앱마다 5달러까지 씀")
    a = p.parse_args()
    apps = a.apps or sorted(f.parent.name for f in HERE.glob("*/scope.yaml"))
    out = Path("runs/cve") / (a.what + ("-ai" if a.ai else ""))
    ai = functools.partial(brain.Brain, brain.connect(brain.MODEL)) if a.ai and a.what == "scan" else None
    versions = [False, True] if a.what == "prove" else [a.fixed]
    with ThreadPoolExecutor(a.jobs) as pool:
        jobs = [pool.submit(one, app, v, a.what == "scan", out, ai) for app in apps for v in versions]
        for j in jobs:
            print(j.result(), flush=True)


if __name__ == "__main__":
    main()
