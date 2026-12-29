"""The whole path against a tiny vulnerable app, its fixed version and a broken deployment."""

import json
import shutil
from pathlib import Path

import pytest
import yaml

from ruleproof.cli import main
from ruleproof.sandbox import docker_available

pytestmark = [pytest.mark.docker,
              pytest.mark.skipif(not docker_available(), reason="Docker is not running")]
MINI = Path(__file__).parent / "fixtures" / "mini"
ABOUT = {"category": "c", "severity": "high", "impact": "i", "fix": "f", "rule": "r"}


def scenario(sid, attack_steps, reached, broken):
    return {"id": sid, "title": sid, **ABOUT,
            "control": {"steps": [{"goto": "/"}], "expect": [{"text": "free plan"}]},
            "attack": {"steps": attack_steps, "reached": reached, "broken_when": broken}}


SCENARIOS = [
    scenario("paywall", [{"goto": "/?paid=1"}], [{"text": "Shop"}], [{"visible": "#export"}]),
    scenario("script", [{"goto": "/?name=<img src=x onerror=alert('{{canary.token}}')>"}],
             [{"text": "Shop"}], [{"dialog": "{{canary.token}}"}]),
    scenario("request", [{"goto": "/preview?url={{collector.url}}/{{canary.token}}"}],
             [{"text": "Shop"}], [{"collector_hit": True}]),
]


def run(tmp_path, name, env, before=None):
    folder = tmp_path / name
    (folder / "scenarios").mkdir(parents=True)
    (folder / "scope.yaml").write_text(yaml.safe_dump({
        "target": {"name": "mini", "source": str(MINI)},
        "authorization": {"owner": "test", "basis": "fixture"},
        "launch": {"command": "python app.py", "port": 8000, "env": env}}))
    for s in SCENARIOS:
        (folder / "scenarios" / f"{s['id']}.yaml").write_text(yaml.safe_dump(s))
    cmd = ["retest", "--before", str(before)] if before else ["run"]
    code = main([*cmd, str(folder / "scope.yaml"), "--out", str(folder / "out"), "--no-scan"])
    record = json.loads((folder / "out" / "result.json").read_text())
    return code, {r["id"]: r["verdict"] for r in record["results"]}, folder / "out"


def test_find_fix_and_retest(tmp_path):
    code, verdicts, before = run(tmp_path, "before", {})
    assert code == 1 and set(verdicts.values()) == {"confirmed"}

    code, verdicts, out = run(tmp_path, "fixed", {"FIXED": "1"}, before)
    assert code == 0 and set(verdicts.values()) == {"held"}
    assert {r["state"] for r in json.loads((out / "retest.json").read_text())} == {"fixed"}

    # a deployment that only shows an error page must not read as fixed
    code, verdicts, out = run(tmp_path, "down", {"DOWN": "1"}, before)
    assert code == 1 and set(verdicts.values()) == {"untested"}
    assert {r["state"] for r in json.loads((out / "retest.json").read_text())} == {"unknown"}


def test_built_target_with_a_service_in_front(tmp_path):
    shutil.copytree(MINI.parent / "front", tmp_path / "front")
    (tmp_path / "scenarios").mkdir()
    (tmp_path / "scope.yaml").write_text(yaml.safe_dump({
        "target": {"name": "mini", "source": str(MINI)},
        "authorization": {"owner": "test", "basis": "fixture"},
        "launch": {"command": "test -f /service/server.py && python app.py", "folder": "front",
                   "port": 8000, "base": "python:3.12-slim", "build": ["touch built"], "front": "gate:8080",
                   "services": [{"name": "gate", "image": "python:3.12-slim", "folder": "front",
                                 "command": "python /service/server.py"}]},
        "accounts": [{"name": "A", "login": {"post": "/token", "json": {}}},
                     {"name": "B", "headers": {"Authorization": "key-of-b"}}]}))
    whoami = {"post": "/whoami", "json": {}, "name": "who"}
    (tmp_path / "scenarios" / "s.yaml").write_text(yaml.safe_dump({
        "id": "s", "title": "s", **ABOUT,
        "control": {"steps": [{"goto": "/"}, {"send": whoami}],
                    "expect": [{"text": "free plan"}, {"answer": {"of": "who", "text": "nobody"}}]},
        "attack": {"steps": [{"send": {"post": "/token", "json": {}, "keep": {"t": "token"}}},
                             {"send": {**whoami, "as": "A", "repeat": 2}},
                             {"send": {**whoami, "headers": {"Authorization": "kept {{t}}"},
                                       "name": "kept"}},
                             {"wait": 1},
                             {"send": {**whoami, "as": "B", "hangup": True, "name": "key"}}],
                   "reached": [{"answer": {"of": "key", "text": "key-of-b"}},
                               {"answer": {"of": "kept", "text": "kept 0123456789abcdef-token"}}],
                   "broken_when": [{"answer": {"of": "who", "status": [200],
                                               "text": "Bearer 0123456789abcdef-token"}}]}}))
    code = main(["run", str(tmp_path / "scope.yaml"), "--out", str(tmp_path / "out"), "--no-scan"])
    result, = json.loads((tmp_path / "out" / "result.json").read_text())["results"]
    assert (code, result["verdict"], result["errors"]) == (1, "confirmed", {"control": "", "attack": ""})
