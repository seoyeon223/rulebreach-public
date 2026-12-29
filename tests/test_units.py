"""Scope, scenario, verdict, retest and report rules. No Docker."""

import base64
from datetime import date
from pathlib import Path

import pytest
import yaml

from ruleproof.canary import Canary
from ruleproof.cli import main
from ruleproof.judge import CONFIRMED, HELD, UNTESTED, judge
from ruleproof.report import write_report
from ruleproof.retest import FIXED, NEW, REMAINS, UNKNOWN, compare
from ruleproof.runner import RunError, blocked, check_variables
from ruleproof.scenario import ScenarioError, check_path, fill, load_scenarios, parse
from ruleproof.scope import ScopeError, load_scope

SCOPE = {
    "target": {"name": "t", "source": "app"},
    "authorization": {"owner": "me", "basis": "my own app"},
    "launch": {"command": "python app.py", "port": 8000},
}
SCENARIO = {
    "id": "s", "title": "t", "rule": "r", "category": "c", "severity": "high", "impact": "i",
    "fix": "f",
    "control": {"steps": [{"goto": "/"}], "expect": [{"text": "ok"}]},
    "attack": {"steps": [{"goto": "/?x=1"}], "reached": [{"text": "page"}],
               "broken_when": [{"visible": "#admin"}]},
}


def scope_file(tmp_path, **changes):
    (tmp_path / "app").mkdir(exist_ok=True)
    f = tmp_path / "scope.yaml"
    f.write_text(yaml.safe_dump({**SCOPE, **changes}))
    return f


def seen(text="", visible=(), error=""):
    return {"text": text, "visible": dict.fromkeys(visible, True), "dialogs": [], "downloads": [],
            "collector": [], "error": error}


def test_scope_loads(tmp_path):
    s = load_scope(scope_file(tmp_path))
    assert s.source == (tmp_path / "app").resolve() and s.launch.port == 8000
    s = load_scope(scope_file(tmp_path, accounts=[{"name": "a", "headers": {"X-Api-Key": "k"}}]))
    assert s.accounts[0]["headers"] == {"X-Api-Key": "k"}  # a key instead of a login


@pytest.mark.parametrize("changes, message", [
    ({"authorization": {"owner": "me"}}, "basis"),
    ({"authorization": {}}, "owner"),
    ({"target": {"name": "t", "source": "https://example.com"}}, "URL"),
    ({"target": {"name": "t", "source": "missing"}}, "not found"),
    ({"authorization": {"owner": "a", "basis": "b", "expires": date(2020, 1, 1)}}, "ended"),
    ({"launch": {"command": "x", "port": 1, "requirements": "../secret"}}, "requirements"),
    ({"launch": {"command": "x", "port": 1, "folder": "../app"}}, "launch.folder"),
    ({"accounts": [{"name": "a"}]}, "login"),
    ({"launch": {"command": "x", "port": 1, "entrypoint": "sh"}}, "entrypoint"),
])
def test_scope_refuses(tmp_path, changes, message):
    with pytest.raises(ScopeError, match=message):
        load_scope(scope_file(tmp_path, **changes))


@pytest.mark.parametrize("path", ["http://example.com", "//example.com/x", "/\\example.com", "x"])
def test_goto_stays_on_the_target(path):
    with pytest.raises(ScenarioError):
        check_path(path, "s")


def test_scenario_needs_a_control():
    with pytest.raises(ScenarioError, match="control"):
        parse({k: v for k, v in SCENARIO.items() if k != "control"}, "s.yaml")


def test_digest_follows_the_attack_not_the_wording():
    base = parse(SCENARIO, "s").digest
    assert parse({**SCENARIO, "title": "other"}, "s").digest == base
    changed = {**SCENARIO, "attack": {**SCENARIO["attack"], "steps": [{"goto": "/"}]}}
    assert parse(changed, "s").digest != base


def test_fill_and_unknown_variables(tmp_path):
    assert fill([{"goto": "{{ a.b }}/x"}], {"a.b": "/y"}) == [{"goto": "/y/x"}]
    s = parse({**SCENARIO, "attack": {**SCENARIO["attack"], "steps": [{"goto": "{{nope}}"}]}}, "s")
    with pytest.raises(RunError, match="nope"):
        check_variables([s], load_scope(scope_file(tmp_path)))


def test_denied_effect_and_step_limit(tmp_path):
    scope = load_scope(scope_file(tmp_path, deny=["delete"]))
    assert "delete" in blocked(parse({**SCENARIO, "effects": ["delete"]}, "s"), scope, 99)
    assert blocked(parse(SCENARIO, "s"), scope, 1)
    assert blocked(parse(SCENARIO, "s"), scope, 2) == ""


@pytest.mark.parametrize("control, attack, verdict", [
    (seen("ok"), seen("page", ["#admin"]), CONFIRMED),
    (seen("ok"), seen("page"), HELD),
    (seen("ok"), seen("503"), UNTESTED),  # the attack never got there
    (seen("503"), seen("page", ["#admin"]), UNTESTED),  # the app itself is not working
    (seen("ok", ["#admin"]), seen("page", ["#admin"]), UNTESTED),  # normal use looks the same
])
def test_verdicts(control, attack, verdict):
    s = parse(SCENARIO, "s")
    assert judge(control, attack, s.control_expect, s.attack_reached, s.broken_when,
                 Canary.new())[0] == verdict


def test_any_group():
    c = Canary.new()
    reached = [{"text": "a"}, {"any": [{"text": "b"}, {"text": "c"}]}]
    held = judge(seen("ok"), seen("a c"), [{"text": "ok"}], reached, [{"text": "z"}], c)
    short = judge(seen("ok"), seen("a"), [{"text": "ok"}], reached, [{"text": "z"}], c)
    assert (held[0], short[0]) == (HELD, UNTESTED)


def test_canary_image():
    c = Canary.new()
    assert c.image_in(c.png()) and not c.image_in(Canary.new().png())
    assert not c.image_in(b"%PDF-1.4 not really a pdf")
    got = {**seen("page"), "downloads": [{"name": "a", "data": base64.b64encode(c.png()).decode()}]}
    assert judge(seen("ok"), got, [{"text": "ok"}], [{"text": "page"}], [{"canary_image": True}],
                 c)[0] == CONFIRMED


def result(verdict, digest="d", sid="s"):
    return {"id": sid, "title": "a | b", "rule": "r", "category": "c", "severity": "high",
            "impact": "i", "fix": "f", "digest": digest, "verdict": verdict, "reason": "why",
            "steps": [{"goto": "/"}], "evidence": []}


def record(*results):
    return {"target": "t", "authorization": {"owner": "o", "basis": "b", "expires": None},
            "deny": [], "started_at": "2026-12-24T01:00:00+00:00",
            "finished_at": "2026-12-24T01:01:00+00:00", "results": list(results)}


@pytest.mark.parametrize("before, after, state", [
    (result(CONFIRMED), result(HELD), FIXED),
    (result(CONFIRMED), result(CONFIRMED), REMAINS),
    (result(CONFIRMED), result(UNTESTED), UNKNOWN),
    (result(CONFIRMED), result(HELD, "changed"), UNKNOWN),
    (result(HELD), result(CONFIRMED), NEW),
])
def test_retest_states(before, after, state):
    assert compare(record(before), record(after))[0]["state"] == state


def test_dropped_scenario_is_not_fixed():
    assert compare(record(result(CONFIRMED)), record())[0]["state"] == UNKNOWN


def test_report_lists_what_was_not_tested():
    text = write_report(record(result(CONFIRMED), result(UNTESTED, sid="u")))
    assert "1개에서 문제를 확인" in text and "시험 못 함" in text and "a \\| b" in text


def test_shipped_target_files_are_valid(capsys):
    assert main(["check", "targets/mini-shop/scope.yaml"]) == 0
    assert "시나리오 1개" in capsys.readouterr().out


@pytest.mark.parametrize("send", [
    {"json": {}}, {"get": "/a", "post": "/b"}, {"get": "http://evil.example/"},
    {"get": "/a", "repeat": 5000}, {"get": "/a", "sudo": True},
    {"get": "/a", "page": "http://evil.example/"}, {"post": "/a", "files": {"f": {"name": "a.md"}}}, {"get": "/a", "keep": {"x": {"find": "no group"}}},
    {"get": "/a", "keep": {"x": {"find": "("}}}])
def test_send_step_refuses(send):
    data = {**SCENARIO, "attack": {**SCENARIO["attack"], "steps": [{"send": send}]}}
    with pytest.raises(ScenarioError):
        parse(data, "x")


def test_send_step_takes_values_from_a_page():
    send = {"get": "/a", "page": "/form", "renew": ["_csrf"], "keep": {"id": "data.id", "t": {"find": "token=([0-9a-f]+)"}}}
    parse({**SCENARIO, "attack": {**SCENARIO["attack"], "steps": [{"send": send}]}}, "x")


def test_the_cve_exam_is_complete():
    apps = sorted(Path("benchmarks/cve").glob("*/scope.yaml"))
    roles = [yaml.safe_load((f.parent / "truth.yaml").read_text(encoding="utf-8"))["role"] for f in apps]
    assert roles == ["develop"] * 50  # all opened: new sealed apps come before the next measurement
    for f in apps:
        assert len(load_scenarios(load_scope(f).scenarios)) == 1
        assert yaml.safe_load(f.read_text(encoding="utf-8"))["fixed"]
