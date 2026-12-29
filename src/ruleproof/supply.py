"""Checks that run on the host over the source folder: known-vulnerable packages and secrets.

Package names and versions are sent to pypi.org and registry.npmjs.org only when the scope
file says scan.package_lookup: true, because they tell others what a private target uses.
"""

from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .box.rpscan.catalog import CHECKS
from .box.rpscan.config import KEYS
from .hints import CODE, files

ASSIGNED = re.compile(r"(?i)\b(\w*(?:secret|password|passwd|api_?key|token)\w*)\s*[:=]\s*[\"']"
                      r"([^\"'\s{}$<>]{12,})[\"']")
PLACEHOLDER = re.compile(r"(?i)example|your|change|test|dummy|placeholder|xxxx|sample|\*\*\*|^[a-z_.-]+$")
TEXT = CODE | {".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".properties", ".pem", ".key"}


def _finding(check: str, where: str, proof: str, response: str = "", severity: str = "") -> dict:
    c = CHECKS[check]
    return {"check": check, "where": where, "proof": proof, "request": "", "response": response,
            "severity": severity or c.severity, "title": c.title, "screenshot": ""}


def _check(cid: str, where: list[str], findings: list[dict], reason: str = "") -> dict:
    hits = [f for f in findings if f["check"] == cid]
    return {"id": cid, "status": "confirmed" if hits else "held" if where else "untested",
            "tested": len(where), "found": len(hits), "where": sorted(where), "reason": reason}


def _json(url: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data, {"Content-Type": "application/json",
                                             "User-Agent": "ruleproof"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def packages(source: Path) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """(PyPI, npm) packages with an exact version."""
    py, npm = {}, {}
    for f in files(source, {".txt", ".lock", ".json"}):
        if re.fullmatch(r"requirements[\w.-]*\.txt", f.name):
            raw = f.read_bytes()
            text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig",
                              "replace")
            for m in re.finditer(r"(?m)^\s*([\w.-]+)(?:\[[^\]]*\])?\s*==\s*([\w.!+-]+)", text):
                py[(m.group(1).lower(), m.group(2))] = 1
        elif f.name in ("poetry.lock", "uv.lock"):
            text = f.read_text(encoding="utf-8", errors="replace")
            for m in re.finditer(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', text):
                py[(m.group(1).lower(), m.group(2))] = 1
        elif f.name == "package-lock.json":
            try:
                lock = json.loads(f.read_text(encoding="utf-8"))
            except ValueError:
                continue
            for path, p in (lock.get("packages") or {}).items():
                name = path.rpartition("node_modules/")[2]
                if name and p.get("version") and not p.get("dev") and not p.get("link"):
                    npm[(name, p["version"])] = 1
    return list(py), list(npm)


def _pypi(pkg: tuple[str, str]) -> tuple[tuple[str, str], list[dict] | None]:
    try:
        data = _json(f"https://pypi.org/pypi/{pkg[0]}/{pkg[1]}/json")
        return pkg, [v for v in data.get("vulnerabilities") or [] if not v.get("withdrawn")]
    except (OSError, ValueError):
        return pkg, None


def _version(v: str) -> list[int]:
    return [int(x) for x in re.findall(r"\d+", v)[:4]]


def _fits(version: str, ranges: str) -> bool:
    """npm range such as ">=1.0.0 <1.2.3 || <0.9" (as advisories write them)."""
    v = _version(version)
    ops = {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
           ">=": lambda a, b: a >= b, "": lambda a, b: a == b, "=": lambda a, b: a == b}
    for part in ranges.split("||"):
        terms = re.findall(r"(<=|>=|<|>|=)?\s*(\d[\w.+-]*)", part)
        if "*" in part or terms and all(ops[o](v[:3], (_version(x) + [0, 0, 0])[:3]) for o, x in terms):
            return True
    return False


def dependencies(source: Path, log: Callable[[str], None]) -> tuple[dict, list[dict]]:
    py, npm = packages(source)
    where, found = [], []
    with ThreadPoolExecutor(8) as pool:
        for (name, ver), vulns in pool.map(_pypi, py):
            if vulns is None:
                continue
            where.append(f"PyPI {name}")
            if vulns:
                ids = [next((a for a in v.get("aliases", []) if a.startswith("CVE")), v["id"])
                       for v in vulns]
                fixed = sorted({x for v in vulns for x in v.get("fixed_in", [])}, key=_version)
                found.append(_finding("dependency", f"PyPI {name}",
                                      f"`{name} {ver}`에 공개된 취약점 {len(set(ids))}개가 있습니다: "
                                      f"{', '.join(sorted(set(ids))[:6])}."
                                      + (f" 모두 고쳐진 버전은 {fixed[-1]} 이상입니다." if fixed else ""),
                                      "\n".join((v.get("summary") or v.get("details") or "")[:160]
                                                for v in vulns[:4])))
    if npm:
        try:
            body: dict[str, list[str]] = {}
            for name, ver in npm:
                body.setdefault(name, []).append(ver)
            answer = _json("https://registry.npmjs.org/-/npm/v1/security/advisories/bulk", body)
            where += [f"npm {n}" for n in body]
            for name, advisories in answer.items():
                bad = [a for a in advisories
                       if any(_fits(v, a["vulnerable_versions"]) for v in body.get(name, []))]
                if bad:
                    worst = min((a["severity"] for a in bad),
                                key=["critical", "high", "moderate", "low", "info"].index)
                    found.append(_finding(
                        "dependency", f"npm {name}",
                        f"`{name} {', '.join(body[name])}`에 공개된 취약점 {len(bad)}개가 있습니다.",
                        "\n".join(f"{a['title']} ({a['url']}, 취약한 버전 {a['vulnerable_versions']})"
                                  for a in bad[:4]),
                        {"critical": "high", "high": "medium"}.get(worst, "low")))
        except (OSError, ValueError, KeyError) as exc:
            log(f"  npm 취약점 목록을 받지 못함: {exc}")
    reason = "" if where else "정확한 버전이 적힌 패키지 목록을 찾지 못함" if not (py or npm) \
        else "취약점 목록을 받지 못함"
    return _check("dependency", where, found, reason), found


def secrets_in(source: Path) -> tuple[dict, list[dict]]:
    found, n = [], 0
    for f in [*files(source, TEXT), *(p for p in source.glob(".env*") if p.is_file())]:
        if f.name in ("package-lock.json", "tsconfig.json"):
            continue
        n += 1
        text, rel = f.read_text(encoding="utf-8", errors="replace"), f.relative_to(source).as_posix()
        for i, line in enumerate(text.splitlines(), 1):
            hit = next(((what, m.group(0)) for what, p in KEYS if (m := re.search(p, line))), None)
            if hit:
                found.append(_finding("source-secret", rel, f"{rel} {i}번째 줄에 {hit[0]} 형식의 값 "
                                      f"`{hit[1][:6]}…`이 있습니다."))
                break
            m = ASSIGNED.search(line)
            if m and not PLACEHOLDER.search(m.group(2)) and re.search(r"\d", m.group(2)):
                found.append(_finding("source-secret", rel, f"{rel} {i}번째 줄의 `{m.group(1)}`에 비밀값으로 "
                                      f"보이는 `{m.group(2)[:3]}…`이 적혀 있습니다. 실제 값인지는 "
                                      "확인하지 못했습니다.", "", "medium"))
                break
    return _check("source-secret", [f"파일 {n}개"] if n else [], found), found


def run(source: Path | None, lookup: bool, log: Callable[[str], None]) -> tuple[list[dict], list[dict]]:
    if source is None:
        return [_check(c, [], [], "소스 코드가 없음") for c in ("dependency", "source-secret")], []
    if lookup:
        dep, a = dependencies(source, log)
    else:
        dep, a = _check("dependency", [], [], "패키지 이름을 외부에 보내는 조회를 켜지 않음 "
                                              "(scan.package_lookup)"), []
    sec, b = secrets_in(source)
    return [dep, sec], [*a, *b]


