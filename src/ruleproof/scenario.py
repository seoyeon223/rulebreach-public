"""Scenario files: one rule the service must keep, and the steps that try to break it.

Every scenario has a control (normal use) and an attack. The control shows that the page
works and that the check can tell normal use from a break. Every `expect` and `reached`
condition must be met; one `broken_when` condition is enough.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

METHODS = ("get", "post", "put", "patch")
SEVERITIES = ("critical", "high", "medium", "low")
STEPS = {"goto", "click", "fill", "upload", "wait", "download", "send"}
CONDITIONS = {"visible", "text", "dialog", "canary_image", "collector_hit",
              "downloaded", "answer"}
SEND = {"get", "post", "put", "patch", "json", "form", "files", "headers", "as", "repeat", "name", "keep", "hangup", "page", "renew", "xml"}
ANSWER = {"of", "status", "text"}
VAR = re.compile(r"\{\{\s*([\w.]+)\s*\}\}")
ID = re.compile(r"[a-z0-9][a-z0-9-]*")
BUILTIN_VARS = {"canary.image", "canary.file", "canary.secret", "canary.token", "collector.url"}


class ScenarioError(Exception):
    pass


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    rule: str
    category: str
    severity: str
    impact: str
    fix: str
    proof: str  # what a confirmed attack showed, in words for the report
    effects: frozenset[str]
    control_steps: list[dict]
    control_expect: list[dict]
    attack_steps: list[dict]
    attack_reached: list[dict]
    broken_when: list[dict]
    digest: str  # of the steps and conditions: a retest must run the same attack

    @property
    def step_count(self) -> int:
        return len(self.control_steps) + len(self.attack_steps)


def _single(item, allowed: set[str], where: str) -> dict:
    if not isinstance(item, dict) or len(item) != 1 or next(iter(item)) not in allowed:
        raise ScenarioError(f"{where}: each entry needs exactly one of {sorted(allowed)}")
    return item


def _conditions(data: dict, key: str, where: str) -> list[dict]:
    """Like _list, and an entry may also be {any: [conditions]}."""
    items = _list(data, key, CONDITIONS | {"any"}, where)
    for i in items:
        if "any" in i:
            _list(i, "any", CONDITIONS, f"{where}.{key}")
    return items


def _list(data: dict, key: str, allowed: set[str], where: str) -> list[dict]:
    items = data.get(key)
    if not isinstance(items, list) or not items:
        raise ScenarioError(f"{where}.{key} must be a non-empty list")
    return [_single(i, allowed, f"{where}.{key}") for i in items]


def parse(data: dict, name: str) -> Scenario:
    if not isinstance(data, dict):
        raise ScenarioError(f"{name}: not a mapping")
    for key in ("id", "title", "rule", "category", "severity", "impact", "fix"):
        if not data.get(key):
            raise ScenarioError(f"{name}: {key} is missing")
    if not ID.fullmatch(str(data["id"])):
        raise ScenarioError(f"{name}: id may only use a-z, 0-9 and -")
    if data["severity"] not in SEVERITIES:
        raise ScenarioError(f"{name}: severity must be one of {SEVERITIES}")
    control, attack = data.get("control"), data.get("attack")
    if not isinstance(control, dict) or not isinstance(attack, dict):
        raise ScenarioError(f"{name}: control and attack are both required")
    parts = {
        "control_steps": _list(control, "steps", STEPS, f"{name}: control"),
        "control_expect": _conditions(control, "expect", f"{name}: control"),
        "attack_steps": _list(attack, "steps", STEPS, f"{name}: attack"),
        "attack_reached": _conditions(attack, "reached", f"{name}: attack"),
        "broken_when": _conditions(attack, "broken_when", f"{name}: attack"),
    }
    for step in parts["control_steps"] + parts["attack_steps"]:
        if "goto" in step:
            check_path(str(step["goto"]), name)
        if "send" in step:
            _check_send(step["send"], name)
    for c in parts["control_expect"] + parts["attack_reached"] + parts["broken_when"]:
        for a in [x["answer"] for x in c.get("any") or [c] if "answer" in x]:
            if not isinstance(a, dict) or set(a) - ANSWER or not set(a) & {"status", "text"}:
                raise ScenarioError(f"{name}: answer takes {sorted(ANSWER)}, with a status or a text")
    digest = hashlib.sha256(json.dumps(parts, sort_keys=True, ensure_ascii=False).encode())
    return Scenario(
        **{k: str(data[k]).strip() for k in
           ("id", "title", "rule", "category", "severity", "impact", "fix")},
        proof=str(data.get("proof") or "").strip(),
        effects=frozenset(str(e) for e in data.get("effects") or []),
        digest=digest.hexdigest()[:16],
        **parts,
    )


def _check_send(s, name: str) -> None:
    methods = [k for k in METHODS if isinstance(s, dict) and k in s]
    if len(methods) != 1 or set(s) - SEND:
        raise ScenarioError(f"{name}: send takes one of get, post, put, patch and {sorted(SEND)}")
    check_path(str(s[methods[0]]), name)
    files = s.get("files") or {}
    if not isinstance(files, dict) or any(not isinstance(f, dict) or not f.get("name") or not isinstance(f.get("text"), str) for f in files.values()):
        raise ScenarioError(f"{name}: files takes a field name, with a name and a text for each file")
    if s.get("page"):
        check_path(str(s["page"]), name)
    for v in (s.get("keep") or {}).values():
        if isinstance(v, dict):
            try:
                one = set(v) == {"find"} and re.compile(str(v["find"])).groups == 1
            except re.error:
                one = False
            if not one:
                raise ScenarioError(f"{name}: keep takes a path in the JSON answer or {{find: a regex with one group}}")
    if not 1 <= int(s.get("repeat", 1)) <= 200:
        raise ScenarioError(f"{name}: repeat must be 1 to 200")


def kept(steps: list[dict]) -> set[str]:
    """Names that a send step fills from its answer, for the steps after it."""
    return {k for s in steps if "send" in s for k in s["send"].get("keep") or {}}


def check_path(path: str, name: str) -> None:
    """Scenarios name a path on the target, never another host."""
    if VAR.match(path):
        return  # checked again once the variable is filled in
    if not path.startswith("/") or path.startswith("//") or "\\" in path:
        raise ScenarioError(f"{name}: goto takes a path that starts with one /, not {path!r}")


def load_scenarios(folder: Path) -> list[Scenario]:
    files = sorted([*folder.glob("*.yaml"), *folder.glob("*.yml")])
    if not files:
        raise ScenarioError(f"no scenario files in {folder}")
    out: list[Scenario] = []
    for f in files:
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ScenarioError(f"{f.name}: {exc}") from exc
        s = parse(data, f.name)
        if any(o.id == s.id for o in out):
            raise ScenarioError(f"{f.name}: id {s.id} is used twice")
        out.append(s)
    return out


def variables(value) -> set[str]:
    return set(VAR.findall(json.dumps(value, ensure_ascii=False)))


def fill(value, names: dict[str, str]):
    """Replace {{name}} everywhere inside a step or condition list."""
    if isinstance(value, str):
        def sub(m: re.Match) -> str:
            if m.group(1) not in names:
                raise ScenarioError(f"unknown variable {m.group(1)}")
            return names[m.group(1)]
        return VAR.sub(sub, value)
    if isinstance(value, list):
        return [fill(v, names) for v in value]
    if isinstance(value, dict):
        return {k: fill(v, names) for k, v in value.items()}
    return value
