"""The part that asks a language model, against a scripted model: no key, no internet, no cost."""

import json
from collections import deque
from pathlib import Path

import pytest
import yaml

from ruleproof import brain, cli
from ruleproof.report import write_report
from ruleproof.sandbox import docker_available
from ruleproof.scenario import ScenarioError
from ruleproof.scope import load_scope

anthropic = pytest.importorskip("anthropic")
httpx = pytest.importorskip("httpx2")
MINI = Path(__file__).parent / "fixtures" / "mini"
HOLE = {
    "kind": "ssrf", "title": "미리 보기가 안쪽 주소에 요청함", "rule": "서버는 안쪽 주소에 요청하지 않는다", "impact": "i", "fix": "f", "severity": "high",
    "code": [{"path": "app.py", "line": 1}],
    "control_steps": [{"send": {"get": "/", "name": "home"}}], "control_expect": [{"answer": {"of": "home", "text": "free plan"}}],
    "attack_steps": [{"send": {"get": "/preview?url={{collector.url}}/{{canary.token}}", "name": "hit"}}],
    "reached": [{"answer": {"of": "hit", "status": 200}}], "broken_when": [{"collector_hit": True}]}


class Model:
    """Answers with what the test wrote, through the real client."""

    def __init__(self, *answers, usage=(100, 10)):
        self.answers, self.usage, self.asked = deque(answers), usage, []
        self.client = anthropic.Anthropic(api_key="test", max_retries=0, http_client=anthropic.DefaultHttpxClient(
            transport=httpx.MockTransport(self.answer)))

    def answer(self, request):
        if request.method == "GET":
            return httpx.Response(200, json={"type": "model", "id": "claude-opus-5-6", "display_name": "x", "created_at": "2026-01-01T00:00:00Z"})
        self.asked.append(json.loads(request.content))
        said = self.answers.popleft() if self.answers else "끝"
        stop = "tool_use" if isinstance(said, tuple) else "end_turn"
        if isinstance(said, dict) and "stop" in said:
            stop, said = said["stop"], ("prove", HOLE)
        events = [("message_start", {"message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "content": [],
                                                 "stop_reason": None, "stop_sequence": None,
                                                 "usage": {"input_tokens": self.usage[0], "output_tokens": 0}}})]
        if isinstance(said, tuple):
            events += [("content_block_start", {"index": 0, "content_block": {"type": "tool_use", "id": f"toolu_{len(self.asked)}", "name": said[0], "input": {}}}),
                       ("content_block_delta", {"index": 0, "delta": {"type": "input_json_delta", "partial_json": json.dumps(said[1])}})]
        else:
            text = said if isinstance(said, str) else json.dumps(said)
            events += [("content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}}),
                       ("content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": text}})]
        events += [("content_block_stop", {"index": 0}),
                   ("message_delta", {"delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": self.usage[1]}}),
                   ("message_stop", {})]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, text="".join(
            f"event: {k}\ndata: {json.dumps({'type': k, **v})}\n\n" for k, v in events))

    def results(self, n):
        """What the model was told after its N-th answer."""
        return self.asked[n]["messages"][-1]["content"][0]


def scope(tmp_path, **changes):
    f = tmp_path / "scope.yaml"
    f.write_text(yaml.safe_dump({
        "target": {"name": "mini", "source": str(MINI)}, "authorization": {"owner": "test", "basis": "fixture"},
        "launch": {"command": "python app.py", "port": 8000}, "accounts": [{"name": "A", "about": "읽기만", "login": {"post": "/login", "json": {"password": "do-not-tell"}}}],
        **changes}))
    return load_scope(f)


def thinker(tmp_path, model, verdict="confirmed", dollars=5.0, **changes):
    def run(s, folder):
        folder.mkdir(parents=True)
        (folder / "attack-answers.json").write_text(json.dumps([{"name": "hit", "status": 200, "text": "seen"}]))
        return {"verdict": verdict, "reason": "이유", "steps": s.attack_steps, "evidence": [], "errors": {}}
    return brain.Brain(model.client, scope(tmp_path, **changes), ("a", "b"), brain.Code(MINI), tmp_path / "out", brain.Money(dollars), run, lambda s: None)


def test_only_code_can_be_read(tmp_path):
    for name in ("app.py", ".env", "key.pem", "sub/view.php", "node_modules/x/index.js"):
        (tmp_path / "in" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "in" / name).write_text("secret = 1\n")
    (tmp_path / "outside.py").write_text("x")
    (tmp_path / "in" / "link.py").symlink_to(tmp_path / "outside.py")
    code = brain.Code(tmp_path / "in")
    assert set(code.files) == {"app.py", "sub/view.php"}
    assert code.list("") == "app.py\nsub/ (1 files)" and code.read("../outside.py") == "no such file"
    assert code.search("secret", "sub") == "sub/view.php:1: secret = 1" and "not a regular" in code.search("(")
    assert brain.Code(None).list("") == "nothing there"


@pytest.mark.parametrize("change, message", [
    ({"broken_when": [{"answer": {"of": "hit", "status": 200}}]}, "4 letters"),
    ({"broken_when": [{"answer": {"of": "home", "text": "free plan"}}]}, "name of a send of the attack"),
    ({"broken_when": [{"any": [{"dialog": "1"}]}]}, "dialog"),
    ({"attack_steps": [{"click": "#delete"}]}, "only send, goto and wait"),
    ({"attack_steps": [{"send": {"get": "/", "as": "nobody"}}]}, "no account"),
    ({"attack_steps": [{"send": {"get": "/", "repeat": 100}}]}, "repeat"),
    ({"attack_steps": [{"goto": "http://example.com"}]}, "goto"),
    ({"attack_steps": "/"}, "list"),
])
def test_a_scenario_of_the_model_must_be_able_to_show_a_break(tmp_path, change, message):
    assert brain.scenario(HOLE, scope(tmp_path)).id.startswith("ai-")
    with pytest.raises(ScenarioError, match=message):
        brain.scenario({**HOLE, **change}, scope(tmp_path))


def test_the_model_obeys_what_the_owner_forbids(tmp_path):
    s = scope(tmp_path, deny=["write"])
    with pytest.raises(ScenarioError, match="only GET"):
        brain.scenario({**HOLE, "attack_steps": [{"send": {"post": "/x", "name": "hit"}}]}, s)


def test_a_confirmed_and_reviewed_finding_is_kept(tmp_path):
    model = Model(("read_file", {"path": "app.py"}), ("prove", HOLE), {"real": True, "why": "서버가 요청함"}, "끝")
    b = thinker(tmp_path, model)
    told = b.work("Already found: nothing")
    (r,) = b.results
    assert r["ai"] == {"kind": "ssrf", "where": "GET /preview?url={{collector.url}}/{{canary.token}}", "requests": ["GET /preview?url={{collector.url}}/{{canary.token}}"]}
    assert "서버가 요청함" in r["reason"] and "app.py:1" in r["reason"] and told["dropped"] == []
    assert "def " in model.results(1)["content"] and "confirmed" in model.results(3)["content"]
    first = model.asked[0]
    assert first["fallbacks"] == "default" and "읽기만" in first["system"] and "do-not-tell" not in json.dumps(model.asked)
    assert "Already confirmed" in model.asked[4]["messages"][0]["content"]  # the next pass knows
    saved = yaml.safe_load(next((tmp_path / "out" / "ai-scenarios").glob("*.yaml")).read_text())
    assert saved["id"] == r["id"]
    record = {"target": "t", "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:00+00:00", "deny": [], "scan": None,
              "authorization": {"owner": "o", "basis": "b", "expires": None}, "results": b.results, "ai": told}
    report = write_report(record)
    assert "AI가 코드를 읽고 한 점검" in report and "**1건을 확인**" in report and "직접 쓴 시나리오는" not in report


@pytest.mark.parametrize("verdict, review, why", [
    ("held", [], "이유"), ("confirmed", [{"real": False, "why": "관리자의 정상 기능"}], "관리자의 정상 기능"),
    ("confirmed", ["잘 모르겠음"], "읽지 못함")])
def test_what_is_not_shown_or_not_a_flaw_is_dropped(tmp_path, verdict, review, why):
    b = thinker(tmp_path, Model(("prove", HOLE), *review), verdict)
    told = b.work("")
    assert b.results == [] and why in told["dropped"][0]["why"]
    assert not (tmp_path / "out" / "ai-scenarios").exists()


def test_it_stops_at_the_limit_and_runs_nothing_from_a_cut_off_answer(tmp_path):
    model = Model(*[("list_files", {"folder": ""})] * 99, usage=(1_000_000, 0))  # four dollars each
    b = thinker(tmp_path, model, dollars=9)
    assert len(b.work("")["notes"]) == 3 and b.money.spent == 12
    b = thinker(tmp_path, Model({"stop": "max_tokens"}))
    assert "max_tokens" in b.work("")["notes"][0] and b.results == [] and b.dropped == []


def test_an_api_error_keeps_what_was_found(tmp_path):
    model = Model(("prove", HOLE), {"real": True, "why": "w"})
    plain = model.answer
    model.client = anthropic.Anthropic(api_key="t", max_retries=0, http_client=anthropic.DefaultHttpxClient(transport=httpx.MockTransport(
        lambda q: plain(q) if model.answers else httpx.Response(500, json={"type": "error", "error": {"type": "api_error", "message": "x"}}))))
    b = thinker(tmp_path, model)
    assert "API 오류" in b.work("")["notes"][0] and len(b.results) == 1


@pytest.mark.docker
@pytest.mark.skipif(not docker_available(), reason="Docker is not running")
def test_ai_finds_a_hole_in_the_sandbox_and_a_retest_plays_it_again(tmp_path, monkeypatch, capsys):
    model = Model(("send_requests", {"steps": [{"send": {"get": "/", "name": "home"}}]}), ("prove", HOLE), {"real": True, "why": "w"})
    monkeypatch.setattr(brain, "connect", lambda m: model.client)
    s = scope(tmp_path, accounts=[]).file
    assert cli.main(["run", str(s), "--no-scan", "--ai", "--out", str(tmp_path / "one")]) == 1
    assert "[home] HTTP 200" in model.results(1)["content"] and "free plan" in model.results(1)["content"]
    record = json.loads((tmp_path / "one" / "result.json").read_text())
    assert [r["verdict"] for r in record["results"]] == ["confirmed"] and record["ai"]["tries"] == 1
    assert cli.main(["retest", str(s), "--no-scan", "--before", str(tmp_path / "one"), "--out", str(tmp_path / "two")]) == 1
    assert "남아 있음" in capsys.readouterr().out
