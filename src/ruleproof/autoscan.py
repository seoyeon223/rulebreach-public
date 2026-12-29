"""The automatic scan, host side: gather hints, run it in the sandbox, save the evidence."""

from __future__ import annotations

import base64
import re
from collections.abc import Callable
from pathlib import Path

from . import supply
from .box.rpscan.catalog import CHECKS
from .canary import Canary
from .sandbox import Sandbox
from .scope import Scope


def run_scan(scope: Scope, images: tuple[str, str], out: Path, log: Callable[[str], None], told: dict) -> dict:
    """TOLD: what hints.read() found in the code."""
    canary, limits = Canary.new(), scope.scan
    job = {
        **told, "accounts": list(scope.accounts), "deny": sorted(scope.deny),
        "canary": {"text_path": canary.text_path, "secret": canary.secret,
                   "image_path": canary.image_path,
                   "pixels": base64.b64encode(canary.pixels).decode()},
        "setup": limits["setup"], "requests": limits["requests"], "start": limits["start"], "exclude": limits["exclude"], "pages": limits["pages"],
        "llm": any("//llm:8000" in v for v in scope.launch.env.values()),
        "max_requests": limits["max_requests"], "seconds": limits["minutes"] * 60}
    log(f"  소스에서 찾은 단서: 경로 {len(job['routes'])}개, 주소 값 {len(job['params'])}개, "
        f"예시 파일 {len(job['seeds'])}개")
    with Sandbox(scope, images, canary, watch=True) as box:
        if not box.watch:
            log("  대상 안쪽은 볼 수 없어 바깥에서만 점검함")
        result = box.scan(job, limits["minutes"] * 60 + 600, lambda s: log("  " + s))
    checks, findings = supply.run(scope.source, limits["package_lookup"], log)
    result["checks"] += checks
    result["findings"] += findings
    order = list(CHECKS)
    result["findings"].sort(key=lambda f: (order.index(f["check"]), f["where"]))
    folder = out / "evidence" / "scan"
    for n, f in enumerate(result["findings"], 1):
        shot = f.pop("screenshot")
        f["evidence"] = []
        if shot:
            folder.mkdir(parents=True, exist_ok=True)
            name = f"{n:02d}-{re.sub(r'[^a-z0-9-]', '', f['check'])}.png"
            (folder / name).write_bytes(base64.b64decode(shot))
            f["evidence"].append(f"evidence/scan/{name}")
    return result
