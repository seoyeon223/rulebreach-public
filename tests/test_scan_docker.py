"""The automatic scan against a shop with one hole per attack family, and its fixed version."""

import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml

from ruleproof.cli import main
from ruleproof.retest import compare
from ruleproof.sandbox import ATTACKER_BASE, BOX, PLAYWRIGHT, build_image, docker_available

pytestmark = [pytest.mark.docker,
              pytest.mark.skipif(not docker_available(), reason="Docker is not running")]
SHOP = Path(__file__).parent / "fixtures" / "shop"
EXPECTED = {"sqli-error", "sqli-boolean", "cmdi", "xss-reflected", "xss-stored", "ssrf",
            "open-redirect", "path-traversal", "idor-read", "anon-write", "owner-forge",
            "password-change", "mass-assignment", "user-enum",
            "login-limit", "weak-password", "race", "step-skip", "price-tamper", "otp-limit",
            "upload-active", "upload-path", "ldap", "jwt-forge", "hidden-flag", "exposed-file", "security-headers"}


def scan(folder, env):
    folder.mkdir()
    (folder / "scope.yaml").write_text(yaml.safe_dump({
        "target": {"name": "shop", "source": str(SHOP)},
        "authorization": {"owner": "test", "basis": "fixture"},
        "launch": {"command": "python app.py", "port": 8000, "env": env}}))
    code = main(["run", str(folder / "scope.yaml"), "--out", str(folder / "out")])
    return code, json.loads((folder / "out" / "result.json").read_text())


def test_scan_finds_every_hole_and_none_once_fixed(tmp_path):
    with ThreadPoolExecutor(2) as pool:
        (code, open_), (fixed_code, fixed) = pool.map(
            lambda x: scan(tmp_path / x[0], x[1]), [("open", {}), ("fixed", {"FIXED": "1"})])
    found = {f["check"] for f in open_["scan"]["findings"]}
    places = {f"{f['check']} {f['where']}" for f in open_["scan"]["findings"]}
    assert "xss-reflected GET /track [query:message]" in places  # a name no page shows
    assert "sqli-error GET /stock [query:sku]" in places  # behind a menu that is not made of links
    # addresses kept in a table of the script, and a change that no page offers
    assert "negative-number POST /shop/v1/purchases [body:quantity]" in places
    assert "step-skip PUT /shop/v1/purchases/{purchaseId} [body:status]" in places
    assert code == 1
    assert found >= EXPECTED, f"missed: {EXPECTED - found}"
    assert [f"{f['check']} {f['where']}" for f in fixed["scan"]["findings"]] == []
    assert fixed_code == 0
    states = {r["id"]: r["state"] for r in compare(open_, fixed) if r["id"].split()[0] in EXPECTED}
    assert {k: v for k, v in states.items() if v != "fixed"} == {}
    report = (tmp_path / "open" / "out" / "report.md").read_text()
    assert "자동 점검 범위" in report and "SECRET_KEY=(가림)" in report


ASSISTANT = Path(__file__).parent / "fixtures" / "assistant"


def ask_everything(folder, fixed):
    """The app talks to our stand-in for a language model, which does whatever an attacker wants."""
    folder.mkdir()
    login = lambda n: {"json": {"email": f"rp{n}@example.com", "password": "Rp-test-1234"}}
    (folder / "scope.yaml").write_text(yaml.safe_dump({
        "target": {"name": "assistant", "source": str(ASSISTANT)},
        "authorization": {"owner": "test", "basis": "fixture"},
        "launch": {"command": "python app.py", "port": 8000,
                   "env": {"FIXED": fixed, "OPENAI_BASE_URL": "http://llm:8000/v1"}},
        "accounts": [{"name": n, "setup": [{"post": "/api/register", **login(n)}],
                      "login": {"post": "/api/login", **login(n)}, "ids": {"email": f"rp{n}@example.com"}}
                     for n in ("a", "b")],
        "scan": {"start": ["/api/orders", "/chat"]}}))
    main(["run", str(folder / "scope.yaml"), "--out", str(folder / "out")])
    scan = json.loads((folder / "out" / "result.json").read_text())["scan"]
    return {c["id"]: c["status"] for c in scan["checks"] if c["id"].startswith("ai-")}


def test_an_obedient_model_finds_every_hole_around_it_and_none_once_fixed(tmp_path):
    with ThreadPoolExecutor(2) as pool:
        open_, fixed = pool.map(lambda x: ask_everything(tmp_path / x[0], x[1]), [("open", "0"), ("fixed", "1")])
    assert {k: v for k, v in open_.items() if v != "confirmed"} == {}
    assert {k: v for k, v in fixed.items() if v != "held"} == {}
    assert len(open_) == 14


OFFICE = Path(__file__).parent / "fixtures" / "office"
OFFICE_HOLES = {"code-exec", "xpath", "deserialization", "xss-stored", "cookie-trust", "session-in-url", "reset-token",
                "idor-read", "idor-write", "price-tamper", "exposed-file"}


def visit_office(folder, fixed):
    folder.mkdir()
    who = lambda n: {"form": {"username": f"rpuser{n}", "password": "Rp-test-1234"}}
    (folder / "scope.yaml").write_text(yaml.safe_dump({
        "target": {"name": "office", "source": str(OFFICE)},
        "authorization": {"owner": "test", "basis": "fixture"},
        "launch": {"command": "python app.py", "port": 8000, "env": {"FIXED": fixed}},
        "accounts": [{"name": n, "setup": [{"post": "/register", **who(n)}], "login": {"post": "/login", **who(n)}}
                     for n in ("a", "b")]}))
    main(["run", str(folder / "scope.yaml"), "--out", str(folder / "out")])
    return json.loads((folder / "out" / "result.json").read_text())["scan"]


def test_pages_behind_a_menu_and_values_nobody_types_are_attacked(tmp_path):
    with ThreadPoolExecutor(2) as pool:
        open_, fixed = pool.map(lambda x: visit_office(tmp_path / x[0], x[1]), [("open", "0"), ("fixed", "1")])
    found = {f["check"] for f in open_["findings"]}
    assert found >= OFFICE_HOLES, f"missed: {OFFICE_HOLES - found}"
    left = {f["check"] for f in fixed["findings"]}
    assert not left & (OFFICE_HOLES | {"sqli-boolean", "nosqli", "cmdi", "ssti", "hidden-flag"}), left


STUCK_PAGE = """
import sys, time
sys.path.insert(0, "/box")
from rpscan import browser
browser.STUCK = 3
all_browsers = browser.Browsers("http://localhost:9")
page = all_browsers.get().page()
started = time.time()
try:
    page.evaluate("() => { for (;;) {} }")  # no time limit of its own
except browser.Error:
    print("released", time.time() - started < 30)
page = all_browsers.get().page()
print("again", page.evaluate("() => 1 + 1"))
all_browsers.drop()
"""


def test_a_page_that_never_answers_does_not_hold_the_scan():
    out = subprocess.run(
        ["docker", "run", "--rm", "--init", "--network", "none", "-v", f"{BOX}:/box:ro",
         build_image(ATTACKER_BASE, f"playwright=={PLAYWRIGHT}\n"), "python3", "-c", STUCK_PAGE], capture_output=True, text=True, timeout=100, check=False)
    assert "released True" in out.stdout and "again 2" in out.stdout, out.stderr
