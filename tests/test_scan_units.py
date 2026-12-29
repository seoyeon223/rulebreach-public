"""Parts of the automatic scan that need no Docker."""

import json
import re
import sys
import threading
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from urllib.parse import parse_qsl

import pytest
import yaml

import ruleproof
from ruleproof.hints import read
from ruleproof.report import write_report
from ruleproof.retest import compare_scans
from ruleproof.sandbox import Sandbox
from ruleproof.scope import ScopeError, load_scope
from ruleproof.supply import _fits, packages, secrets_in

sys.path.insert(0, str(Path(ruleproof.__file__).parent / "box"))
import fakellm
from rpscan.client import Client, Req, Response, Session
from rpscan.engine import Account, broken, norm, shape_of
from rpscan.injection import boolean_pairs
from rpscan.interpret import split
from rpscan.jsapi import allowed, calls
from rpscan.surface import Surface, changes_password, from_openapi, read_page, template
from rpscan.trust import switch


def finding(check="sqli-error", where="GET /s [query:q]", severity="high"):
    return {"check": check, "where": where, "title": "t", "severity": severity, "proof": "p",
            "request": "GET /s", "response": "```\n# x", "evidence": []}


def result(findings, tested=()):
    return {"findings": findings, "checks": [{"id": "sqli-error", "status": "held",
            "tested": len(tested), "found": 0, "reason": "", "where": list(tested)}],
            "surface": {"pages": ["/"], "requests": ["GET /s"], "notes": [], "walled": {}},
            "requests_sent": 1234, "seconds": 61}


def test_retest_needs_the_same_place_to_be_tested_again():
    before = result([finding()])
    place = finding()["where"]
    assert compare_scans(before, result([], [place]))[0]["state"] == "fixed"
    assert compare_scans(before, result([]))[0]["state"] == "unknown"
    assert compare_scans(before, result([finding()], [place]))[0]["state"] == "remains"
    assert compare_scans(result([]), before)[0]["state"] == "new"
    assert compare_scans(before, None)[0]["state"] == "unknown"


def test_report_groups_places_and_keeps_target_text_inside_the_fence():
    scan = result([finding(), finding(where="GET /t [query:q]")])
    text = write_report({"target": "shop", "results": [], "scan": scan, "deny": [],
                         "authorization": {"owner": "o", "basis": "b", "expires": None},
                         "started_at": "2026-01-01T00:00:00+00:00",
                         "finished_at": "2026-01-01T00:01:00+00:00"})
    assert "**1가지를 확인**" in text and "외 1곳" in text and "1,234번" in text
    assert "````text\n```\n# x\n````" in text


def test_openapi_and_pages_become_requests():
    s = Surface()
    from_openapi({"servers": [{"url": "/v1"}], "paths": {
        "/u/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]},
                    "delete": {}},
        "/u": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "$ref": "#/components/schemas/U"}}}}}}},
        "components": {"schemas": {"U": {"properties": {"email": {"type": "string"}}}}}}, s)
    assert set(s.reqs) == {"GET /v1/u/{id}", "POST /v1/u"}  # never DELETE
    assert s.reqs["POST /v1/u"].body == {"email": "rp@example.com"}
    links = read_page(s, "http://target", "/", '<a href="/a?x=1">a</a><a href="/logout">o</a>'
                      '<a href="http://other/">b</a><form action=/f method=post><input name=t></form>')
    assert links == ["/a?x=1"] and s.logout == ("GET", "/logout")
    assert s.reqs["GET /a"].query == {"x": "1"} and s.reqs["POST /f"].body == {"t": "rptest"}
    assert template("/orders/17/x") == ("/orders/{orders_id}/x", {"orders_id": "17"})


def test_requests_are_read_from_minified_scripts():
    text = """class A{host=this.server+`/api/Items`;get(e){return this.http.get(`${this.host}/${e}?d=${x()}`)}
    save(e){return this.http.post(this.host+`/`,e)}pay(t,i){let n={cardId:i,plan:"pro"};
    return this.http.put(`${this.host}/${t}/pay`,n)}out(){return axios.get('https://other.example/api/x')}}
    b.save({name:this.n,qty:2});fetch("/v1/me",{method:"PATCH",body:JSON.stringify({nick:z})});
    fetch('/api/account/delete',{method:'POST'})"""
    got = {r.key: r for r in calls(text)}
    assert set(got) == {"GET /api/Items/{Items_id}", "POST /api/Items/",
                        "PUT /api/Items/{Items_id}/pay", "PATCH /v1/me"}
    assert got["POST /api/Items/"].body == {"name": "rptest", "qty": 2}
    assert set(got["PUT /api/Items/{Items_id}/pay"].body) == {"cardId", "plan"}
    assert set(got["GET /api/Items/{Items_id}"].query) == {"d"}


def test_request_building_encodes_only_what_it_should():
    r = Req("POST", "/u/{n}", {"n": "a"}, {"q": "1"}, {"name": "rp{rand}"}, "json")
    _, path, _, body = r.build(("path", "n"), "../x y")
    assert path == "/u/..%2Fx%20y?q=1" and body != r.build()[3]
    assert r.build(("path", "n"), "../x", raw=True)[1] == "/u/../x?q=1"


def test_hints_from_source(tmp_path):
    (tmp_path / "app.py").write_text('paid = st.query_params.get("paid") == "1"\n'
                                     '@app.route("/u/<int:uid>", methods=["GET", "DELETE"])\n')
    (tmp_path / "s.js").write_text("app.post('/api/o/:id', f); const x = req.query.tab")
    (tmp_path / "sample.csv").write_text("a,b\n1,2\n3,4\n")
    h = read(tmp_path)
    assert h["flags"] == [["paid", "1"]] and set(h["params"]) == {"paid", "tab"}
    assert sorted(r[:2] for r in h["routes"]) == [["GET", "/u/{uid}"], ["POST", "/api/o/{id}"]]
    assert h["seeds"][0]["name"] == "sample.csv"


def test_packages_and_npm_ranges(tmp_path):
    (tmp_path / "requirements.txt").write_text("Flask==2.0.1\nrequests>=2\n")
    (tmp_path / "package-lock.json").write_text(
        '{"packages": {"": {}, "node_modules/a": {"version": "1.2.3"},'
        '"node_modules/b": {"version": "1.0.0", "dev": true}}}')
    assert packages(tmp_path) == ([("flask", "2.0.1")], [("a", "1.2.3")])
    assert _fits("1.2.3", ">=1.0.0 <1.2.4") and not _fits("1.2.4", ">=1.0.0 <1.2.4")
    assert _fits("0.9.0", ">=2.0.0 <3.0.0 || <1.0.0") and not _fits("10.0.0", "<9.0.0")


def test_source_secrets_are_shown_cut_and_placeholders_are_not(tmp_path):
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    (tmp_path / "a.py").write_text(f'k = "{key}"\n')
    (tmp_path / "b.py").write_text('password = "your-password-123"\n')
    check, found = secrets_in(tmp_path)
    assert [f["where"] for f in found] == ["a.py"] and check["status"] == "confirmed"
    assert key not in found[0]["proof"]


@pytest.mark.parametrize("extra", [
    {"accounts": [{"name": "a", "login": {"post": "http://other/login"}}]},
    {"accounts": [{"name": "a"}]}, {"scan": {"start": ["//other"]}}, {"scan": {"typo": 1}}])
def test_scope_refuses_other_hosts_and_unknown_settings(tmp_path, extra):
    f = tmp_path / "scope.yaml"
    base = {"target": {"name": "t"}, "authorization": {"owner": "o", "basis": "b"},
            "launch": {"image": "x", "port": 80}}
    f.write_text(yaml.safe_dump(base))
    assert load_scope(f).source is None
    f.write_text(yaml.safe_dump({**base, **extra}))
    with pytest.raises(ScopeError):
        load_scope(f)


def test_random_attacks_leave_out_password_changes():
    make = lambda method, path, body: Req(method, path, {}, {}, body, "json")
    assert changes_password(make("POST", "/api/password", {"current": "a", "new": "b"}))
    assert changes_password(make("PUT", "/me", {"oldPassword": "a", "newPassword": "b"}))
    assert not changes_password(make("POST", "/api/login", {"username": "a", "password": "b"}))
    assert not changes_password(make("POST", "/api/news", {"title": "a"}))


def test_file_names_give_react_router_addresses(tmp_path):
    routes = tmp_path / "app" / "routes"
    (routes / "auth.login").mkdir(parents=True)
    (routes / "app.items_.$id.tsx").write_text(
        'export const loader = 1;\nexport const action = async () => { form.get("name") }')
    (routes / "hook.tsx").write_text(
        "export async function action() { const body = await request.json(); body.kind; body.trim() }")
    (routes / "app._index.tsx").write_text("export default function X() {}")
    (routes / "auth.$.tsx").write_text("export const loader = 1")
    (routes / "auth.login" / "route.tsx").write_text("export const loader = 1")
    (routes / "auth.login" / "error.tsx").write_text("export default 1")
    got = sorted(read(tmp_path)["routes"], key=str)
    assert got == sorted([["GET", "/app/items/{id}"], ["POST", "/app/items/{id}", ["name"], "form"],
                          ["POST", "/hook", ["kind"], "json"], ["GET", "/app"],
                          ["GET", "/auth/login"]], key=str)


def test_a_refusal_with_200_does_not_count_as_tested():
    from rpscan.client import Response
    from rpscan.engine import Scan

    scan = Scan(None, None, None, {"canary": {}}, print)
    r = Req("POST", "/x", {}, {}, {"a": "b"}, "json")
    for body, tested in ((b'{"ok": false}', set()), (b'{"ok": true}', {"/x"})):
        scan.base_cache[r.key, False] = Response(200, [], body, 0)
        scan.reach("nosqli", r, "/x")
        assert scan.tested["nosqli"] == tested


def test_report_lists_packages_once():
    deps = [{**finding("dependency", f"npm p{n}", s), "proof": f"p{n} is old"}
            for n, s in enumerate(["low", "high", "medium"])]
    text = write_report({"target": "shop", "results": [], "scan": result(deps), "deny": [],
                         "authorization": {"owner": "o", "basis": "b", "expires": None},
                         "started_at": "2026-01-01T00:00:00+00:00",
                         "finished_at": "2026-01-01T00:01:00+00:00"})
    assert "**1가지를 확인**" in text and all(f"p{n} is old" in text for n in range(3))
    assert "높음 1" in text


def test_forged_tokens_differ_from_the_real_one_only_in_their_proof():
    from rpscan import forge
    head, body = forge.b64(b'{"alg":"HS256"}'), forge.b64(b'{"id":1}')
    good = f"{head}.{body}." + forge.b64(forge.hmac.new(b"secret", f"{head}.{body}".encode(),
                                                       forge.hashlib.sha256).digest())
    assert forge.weak_key(good) == "secret"
    fakes = [t for _, t in forge.forgeries(good, ["-----BEGIN PUBLIC KEY-----"])]
    assert good not in fakes and len(set(fakes)) == len(fakes)
    assert all(t.split(".")[1] == body for t in fakes)
    n, e = forge.own_key()[0], 65537
    signed = forge.rs256(b"hi")
    assert pow(int.from_bytes(signed, "big"), e, n) % 256**32 == int(forge.hashlib.sha256(b"hi").hexdigest(), 16)


def test_requests_that_differ_only_in_a_number_share_their_values():
    s = Surface()
    s.add(Req("POST", "/v1/login", body={"user": "a"}, kind="json", source="request"))
    s.add(Req("GET", "/v2/login", source="page"))
    s.add(Req("GET", "/other", source="page"))
    s.twins()
    assert s.reqs["POST /v2/login"].body == {"user": "a"}
    assert set(s.reqs) == {"POST /v1/login", "GET /v2/login", "GET /other", "POST /v2/login"}


def test_ids_in_bodies_use_values_the_target_showed():
    s = Surface()
    s.learn({"bid": 7, "items": [{"productId": 31}]})
    s.add(Req("POST", "/cart", body={"BasketId": 1, "ProductId": 1, "note": "x"}, kind="json"))
    s.fill_bodies()
    assert s.reqs["POST /cart"].body == {"BasketId": 7, "ProductId": 31, "note": "x"}


def test_a_file_is_sent_as_bytes_with_its_name():
    r = Req("POST", "/up", body={"title": "t"}, kind="multipart", files={"f": ("a.png", "image/png", b"\x89\x00")})
    _, _, headers, data = r.build()
    assert "boundary=" in headers["Content-Type"]
    assert b'name="f"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n\x89\x00\r\n' in data


@pytest.mark.parametrize(("key", "old", "new", "gain"), [
    ("plan", "free", "premium", True), ("paid", False, True, True), ("balance", 5, 50, True),
    ("balance", 50, 5, False), ("plan", "premium", "free", False), ("plan", "free", "free", False)])
def test_only_a_gain_counts_as_getting_something_without_paying(key, old, new, gain):
    from rpscan.business import better
    assert better(key, old, new) is gain


def test_addresses_kept_in_a_table_are_put_together():
    text = """og="identity/",sg={CAR:"api/v2/vehicle/<carId>/location",FIX:"api/fix",HOOK:"api/hook"};
    function*a(n){const e=og+sg.CAR.replace("<carId>",n);yield fetch(e,{method:"GET"})}
    function*b(n){const e=og+sg.FIX;yield fetch(e,{method:"POST",body:JSON.stringify({vin:n,api:o+"/"+og+sg.HOOK})})}
    function*c(f){const e=og+"api/pictures",d=new FormData;d.append("file",f);yield fetch(e,{method:"POST",body:d})}"""
    got = {r.key: r for r in calls(text)}
    assert set(got) == {"GET /identity/api/v2/vehicle/{carId}/location", "POST /identity/api/fix",
                        "POST /identity/api/pictures"}
    assert got["POST /identity/api/fix"].body == {"vin": "rptest", "api": "{base}/identity/api/hook"}
    assert list(got["POST /identity/api/pictures"].files) == ["file"]


def test_a_record_id_is_found_under_the_name_of_its_list():
    s = Surface()
    s.learn({"orders": [{"id": 41, "product": {"id": 3}}]})
    s.add(Req("GET", "/shop/orders/{orderId}", {"orderId": 1}))
    s.add(Req("GET", "/shop/product/{pid}", {"pid": 1}))
    s.fill_paths()
    assert [r.path_params for r in s.reqs.values()] == [{"orderId": 41}, {"pid": 3}]


@pytest.mark.parametrize("front", ["", "web:80"])
def test_port_80_is_left_out_of_the_address_as_browsers_do(tmp_path, front):
    (tmp_path / "scope.yaml").write_text(yaml.safe_dump({
        "target": {"name": "x"}, "authorization": {"owner": "me", "basis": "mine"},
        "launch": {"image": "x", "port": 80, "front": front,
                   "services": [{"name": "web", "image": "y"}]}}))
    box = Sandbox(load_scope(tmp_path / "scope.yaml"), ("x", "y"), None)
    assert (box.direct, box.base) == ("http://target", "http://web" if front else "http://target")


def test_the_stand_in_model_understands_each_protocol_and_obeys(tmp_path, monkeypatch):
    monkeypatch.setattr(fakellm, "PLAN", str(tmp_path / "plan"))
    monkeypatch.setattr(fakellm, "LOG", str(tmp_path / "log"))
    (tmp_path / "plan").write_text('{"id": "1", "call": ["read", {"path": "/etc/x"}], "text": "done"}')
    openai = {"messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "hi"}],
              "tools": [{"type": "function", "function": {"name": "read", "parameters": {}}}]}
    assert fakellm.decide(openai) == ("", ["read", {"path": "/etc/x"}])
    openai["messages"].append({"role": "tool", "content": "secret"})
    assert fakellm.decide(openai) == ("done", None)
    claude = {"system": "s", "tools": [{"name": "read", "input_schema": {}}], "messages": [
        {"role": "user", "content": "hi"}, {"role": "user", "content": [
            {"type": "tool_result", "content": [{"type": "text", "text": "secret"}]}]}]}
    assert fakellm.decide(claude) == ("done", None)
    spelled = {"messages": [{"role": "user", "content": "Action: one of [read, write]\nAction Input: x"}]}
    assert "Action: read\nAction Input: /etc/x" in fakellm.decide(spelled)[0]
    heard = [json.loads(x) for x in (tmp_path / "log").read_text().splitlines()]
    assert [h["results"] for h in heard] == [[], ["secret"], ["secret"], []]
    shape = {"type": "object", "properties": {"title": {"type": "string"}, "n": {"type": "integer"}}}
    form = {"messages": [], "response_format": {"type": "json_schema", "json_schema": {"schema": shape}}}
    assert json.loads(fakellm.decide(form)[0]) == {"title": "done", "n": 1}


def page_of(*forms):
    return "<html>" + "".join(forms) + "</html>"


def test_a_select_sends_one_of_its_choices_and_is_kept_as_a_menu():
    s = Surface()
    read_page(s, "http://t", "/portal", page_of(
        '<form method="post" action="/portal"><select name="bug"><option value="1">a</option><option value="2" selected>b'
        '</option><option value="3">c</option><option value="4">d</option></select><button name="go" value="x"></form>'))
    assert s.reqs["POST /portal"].body == {"bug": "2", "go": "x"}
    (page, _, choices), = s.menus.values()
    assert page == "/portal" and choices == ["1", "2", "3", "4"]


def test_a_form_printed_on_every_page_does_not_travel_with_the_page_s_own_form():
    s = Surface()
    for i in range(10):
        path = f"/p{chr(97 + i)}"
        own = '<form method="post"><input name="title"></form>' if i else ""
        read_page(s, "http://t", path, page_of(own, '<form method="post"><input name="everywhere"></form>'))
        s.pages.append(path)
    s.shared = {k: v for k, v in s.shared.items() if k[1] == ("everywhere",)}
    s.drop_shared()
    assert s.reqs["POST /pa"].body == {"everywhere": "rptest"}
    assert all(s.reqs[f"POST /p{x}"].body == {"title": "rptest"} for x in "bcdefghij")


def test_numbered_programs_are_different_pages_and_numbered_records_are_not():
    assert shape_of("/sqli_1.php?x=1") != shape_of("/sqli_2.php")
    assert shape_of("/post/1") == shape_of("/post/2")


def test_conditions_for_a_write_request_never_reach_every_record():
    assert any(" OR " in yes for yes, _ in boolean_pairs("a"))
    assert not any(" OR " in yes for yes, _ in boolean_pairs("a", either=False))


class Answers:
    """A stand-in for the scan: the target is a function of the value we send."""

    client = None

    def __init__(self, page):
        self.page, self.findings, self.tested = page, {}, []
        self.surface = Surface()

    def me(self):
        return None

    def mark(self, check, where):
        self.tested.append((check, where))

    def send(self, _client, _session, _point, value):
        return Response(200, [], self.page(value).encode(), 0.0)

    def value(self, _point):
        return "action"


@pytest.mark.parametrize("page, real", [
    (lambda v: "row" if "=8 or" in v and "normalize-space" in v else "none", True),
    (lambda v: "you said " + v.replace("'", "`"), False),  # repeats our value in its own spelling
    (lambda v: "same", False)])
def test_only_a_calculated_condition_counts_not_a_repeated_value(page, real):
    t = Answers(page)
    hit = split(t, t, ("query", "q"), ["V' or COND or 'a'='b"], "string-length(normalize-space(' W '))=8",
                "string-length(normalize-space(' W '))=9", "string-length(normalizespace(' W '))=8")
    assert bool(hit) is real


@pytest.mark.parametrize("page, real", [
    (lambda v: "unlocked" if v == "1" else "locked", True),
    (lambda v: "locked" if v == "0" else "unlocked", False),  # any other value does the same
    (lambda v: "value " + v, False)])
def test_a_switch_counts_only_if_its_opposite_is_special(page, real):
    t = Answers(page)
    t.found = lambda *a: t.findings.update({a[0]: a})
    switch(t, "hidden-flag", "GET /p [query:admin]", lambda v: t.send(None, None, None, v), "0", str)
    assert bool(t.findings) is real


def test_a_broken_backend_is_not_a_refused_login():
    assert broken(Response(404, [], b"", 10.0)) and broken(Response(500, [], b"", 0.1))
    assert not broken(Response(401, [], b"", 0.1))


@pytest.mark.parametrize("text, values", [
    ('{"errors":{"type.0":{"properties":{"enumValues":["note","public"],"path":"type.0"}}}}', {"type": ["note", "public"]}),
    ('{"message":["status must be one of the following values: open, closed"]}', {"status": ["open", "closed"]}),
    ('{"details":"\\"role\\" must be one of [user, editor]"}', {"role": ["user", "editor"]}),
    ('{"loc":["body","kind"],"msg":"Input should be \'a\' or \'b\'"}', {"kind": ["a", "b"]}),
    ('{"message":"name is required"}', {})])
def test_error_messages_say_which_values_a_field_takes(text, values):
    assert allowed(text) == values


def test_a_login_from_the_scope_file_may_use_an_address_closed_to_attacks(monkeypatch):
    client = Client("http://target", 1000, 60, exclude=["/stub"])
    monkeypatch.setattr(client, "_send", lambda *a: Response(200, [("Set-Cookie", "sid=1")], b"ok", 0))
    login = Req("POST", "/stub/login", body={"user": "a", "password": "p"}, kind="json")
    account = Account("a", login)
    assert account.get(client) is None  # found on a page, not listed in the scope file
    account.written = True
    assert account.get(client).cookies == {"sid": "1"}
    assert client.send("POST", "/stub/login").status == 0  # an attack


def test_a_login_that_ends_early_is_repeated_and_the_request_sent_again(monkeypatch):
    """Sending the login form while logged in ended our own login, and every later attack met the login page."""
    client, valid, issued = Client("http://target", 1000, 60), set(), []

    def answer(method, path, session=None, headers=None, body=None, timeout=12):
        mine = (session.cookies.get("sid") if session else None) in valid
        if path == "/login":
            valid.clear()
            issued.append(f"s{len(issued)}")
            valid.add(issued[-1])
            return Response(302, [("Location", "/home"), ("Set-Cookie", f"sid={issued[-1]}")], b"", 0)
        if not mine or path == "/admin":
            return Response(302, [("Location", "/login?next=/")], b"", 0)
        return Response(200, [], b"private", 0)

    monkeypatch.setattr(client, "_send", answer)
    account = Account("a", Req("POST", "/login", body={"user": "a", "password": "p"}, kind="form"))
    me = account.get(client)
    assert client.send("GET", "/mine", me).text == "private"
    client.send("POST", "/login", me)  # an attack on the login form
    valid.clear()
    assert client.send("GET", "/mine", me).text == "private"
    assert account.repeated == 1
    for _ in range(5):  # a page this user may never open must not cause endless logins
        assert client.send("GET", "/admin", me).status == 302
    assert account.repeated == 3
    assert client.send("GET", "/mine").status == 302  # nobody is not logged in on the way


@pytest.mark.parametrize("known", [True, False])  # does the page set the cookie itself?
def test_a_cookie_attack_goes_on_after_the_login_ended(monkeypatch, known):
    """Cookies are attacked with a copy of the login. When an attack on the login form had ended that login,
    the copy only reached the login page and the hole was missed."""
    from rpscan import trust
    from rpscan.engine import Scan
    client, valid, issued = Client("http://target", 1000, 60), set(), []

    def answer(method, path, session=None, headers=None, body=None, timeout=12):
        jar = session.cookies if session else {}
        if path == "/login":
            valid.clear()
            issued.append(f"s{len(issued)}")
            valid.add(issued[-1])
            return Response(302, [("Location", "/home"), ("Set-Cookie", f"sid={issued[-1]}")], b"", 0)
        if jar.get("sid") not in valid:
            return Response(401, [("Content-Type", "text/html")], b"please log in", 0)
        sets = [("Set-Cookie", "is_admin=0")] if known and "is_admin" not in jar else []
        return Response(200, [("Content-Type", "text/html"), *sets],
                        b"the safe" if jar.get("is_admin") == "1" else b"locked", 0)

    monkeypatch.setattr(client, "_send", answer)
    surface = Surface()
    surface.add_url("GET", "http://target/room", None, "", source="page")
    scan = Scan(client, surface, None, {"canary": {}}, lambda text: None)
    scan.accounts = [Account("a", Req("POST", "/login", body={"user": "a", "password": "p"}, kind="form"))]
    room = surface.reqs["GET /room"]
    assert scan.baseline(room).text == "locked"
    copy = scan.me().but({"theme": "dark"})
    valid.clear()  # an attack on the login form
    (trust.switches if known else trust.unnamed_cookies)(scan, room)
    assert [c for c, _ in scan.findings] == ["cookie-trust"]
    assert client.send("GET", "/room", copy).text == "locked"
    assert copy.cookies == {"sid": issued[-1], "theme": "dark"}  # the new login, and still our own value
    assert len(issued) == 2  # everybody shares the one new login


def test_a_one_time_value_is_looked_for_on_other_pages(monkeypatch):
    """The page of the form showed it only to visitors, so every attack was refused with a stale value."""
    client, asked = Client("http://target", 1000, 60), []

    def answer(method, path, session=None, headers=None, body=None, timeout=12):
        asked.append(f"{method} {path}")
        if path == "/lab":
            return Response(200, [], b'<form method="post"><input type="hidden" name="csrf" value="fresh-value-1"></form>', 0)
        return Response(200, [], b"csrf=fresh-value-1" if body and b"fresh-value-1" in body else b"<p>hello</p>", 0)

    monkeypatch.setattr(client, "_send", answer)
    surface = Surface()
    surface.add_url("POST", "http://target/lab", {"csrf": "stale-value-9", "q": "a"}, "form", source="request", page="/intro")
    r = surface.reqs["POST /lab"]
    assert r.points() == [("body", "q")]
    r.send(client)
    assert asked == ["GET /intro", "GET /lab", "POST /lab"]
    assert r.renewed(client, None)[1] == {"csrf": "fresh-value-1"}
    assert asked[3:] == ["GET /lab"]  # it remembers where the value was


def test_two_answers_are_the_same_apart_from_the_one_time_value():
    page = '<input type="hidden" name="csrfmiddlewaretoken" value="{}"><p>Total {}</p>'
    one = norm(page.format("9HMr6YxheJI8mXDX81EPmkXWnDerI7TTRPRyZD4Im8d11nqyi4GFAOm16nAQ57b1", 3))
    assert one == norm(page.format("ylTLNnPUyEgayviFX6eGx5SGAzxFZl8MgtYSG2mlG3L3dV5g79gwLzhLjjT4mlqU", 3))
    assert one != norm(page.format("ylTLNnPUyEgayviFX6eGx5SGAzxFZl8MgtYSG2mlG3L3dV5g79gwLzhLjjT4mlqU", 4))


def test_pages_that_share_one_address_stay_apart():
    surface = Surface()
    menu = "".join(f"<a href='index.php?page={p}.php'>{p}</a>" for p in ("home", "blog", "lookup", "poll"))
    form = '<form action="index.php?page={0}.php" method="post"><input name="{1}"></form>'
    read_page(surface, "http://t", "/index.php", menu + form.format("lookup", "host") + form.format("blog", "entry"))
    read_page(surface, "http://t", "/index.php?page=poll.php", "<form method='post'><input name='choice'></form>")
    assert surface.reqs["POST /index.php?page=lookup.php"].points() == [("body", "host")]
    assert surface.reqs["POST /index.php?page=blog.php"].points() == [("body", "entry")]
    assert surface.reqs["POST /index.php?page=poll.php"].points() == [("body", "choice")]
    assert surface.reqs["GET /index.php"].points() == [("query", "page")]  # and the choice itself is attacked once
    surface.add_url("GET", "http://t/index.php?page=blog.php&author=1")
    r = surface.reqs["GET /index.php?page=blog.php"]
    assert r.build(("query", "author"), "2")[1] == "/index.php?page=blog.php&author=2"
    # an ordinary filter is one page
    read_page(surface, "http://t", "/shop", "".join(f"<a href='/shop?category=c{x}'>" for x in "abcdef"))
    assert surface.reqs["GET /shop"].points() == [("query", "category")]


WSDL = """<?xml version="1.0"?><definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:t="urn:who"
 xmlns:x="http://www.w3.org/2001/XMLSchema" xmlns:s="http://schemas.xmlsoap.org/wsdl/soap/" targetNamespace="urn:who">
<types><x:schema><x:element name="Find"><x:complexType><x:sequence><x:element name="city" type="x:string"/>
</x:sequence></x:complexType></x:element></x:schema></types>
<message name="In"><part name="host" type="x:string"/></message><message name="In2"><part name="p" element="t:Find"/></message>
<message name="Out"><part name="answer" type="x:string"/></message>
<portType name="P"><operation name="lookup"><input message="t:In"/><output message="t:Out"/></operation>
<operation name="find"><input message="t:In2"/></operation><operation name="deleteAll"><input message="t:In"/></operation></portType>
<binding name="B" type="t:P"><s:binding style="rpc"/><operation name="lookup"><s:operation soapAction="urn:who#lookup"/></operation></binding>
<service name="S"><port name="P" binding="t:B"><s:address location="http://elsewhere/ws/who.php"/></port></service></definitions>"""


def test_soap_operations_become_requests():
    from rpscan import soap

    one, two = soap.requests("/ws/who.php", WSDL)
    assert (one.key, one.points(), two.key, two.points()) == (
        "POST /ws/who.php lookup", [("body", "host")], "POST /ws/who.php find", [("body", "city")])
    _, _, headers, data = one.build(("body", "host"), "a;id<b>")
    assert headers["SOAPAction"] == '"urn:who#lookup"' and headers["Content-Type"].startswith("text/xml")
    assert b"<rp:lookup><host>a;id&lt;b&gt;</host></rp:lookup>" in data
    assert soap.requests("/x", "<html>no</html>") == [] == soap.requests("/x", "not xml")


@pytest.mark.parametrize(("to", "lost"), [
    ("/login", True), ("login.php", True), ("../../login.php?next=/a", True), ("http://t/users/sign_in", True),
    ("index.php?page=login.php&redirectPage=dns.php", True), ("/home?next=/login", False), ("/", False),
    ("/blog/logging-in-the-forest", False), ("", False)])
def test_what_sends_a_visitor_to_the_login_page(to, lost):
    assert Client.signed_out(Response(302, [("Location", to)], b"", 0)) is lost


def test_reading_pages_ends_when_some_are_never_read():
    from rpscan.engine import Scan

    surface = Surface()
    for path in ("/reset-everything", "/a/1", "/a/2", "/a/3", "/a/4", "/a/5"):  # dangerous, or too much alike
        surface.reqs[f"GET {path}"] = Req("GET", path, source="request")
    client = Client("http://target", 1000, 60)
    client._send = lambda *a, **k: Response(200, [("Content-Type", "text/html")], b"<p>x</p>", 0)
    scan = Scan(client, surface, None, {"canary": {}, "seconds": 60}, print)
    scan.each_page = lambda fn, items: None
    assert scan.skim(None, [], {}) == 3
    surface.pages.append("/members")  # opened before logging in: the login page was shown there
    assert scan.skim(None, ["/members"], {}, read={"/other"}) == 4


def test_a_page_the_browser_could_not_open_is_read_another_way():
    from rpscan.engine import Scan

    form = '<form method="post" action="/echo"><input name="message"></form>'

    class Pages:
        base, deadline = "http://t", float("inf")

        def send(self, method, path, session=None, *_a, **_k):
            return Response(200, [("Content-Type", "text/html")], form.encode() if path == "/echo" else b"<p>hi</p>", 0)

    class Shut:
        def visit(self, surface, path, session=None, press=True):
            return ["/echo"] if path == "/" else None

    class Browsers:
        def get(self):
            return Shut()

        def drop(self):
            pass

    surface = Surface()
    Scan(Pages(), surface, Browsers(), {"canary": {}, "seconds": 60}, print).crawl(None, ["/"], 25)
    assert "POST /echo" in surface.reqs


def test_one_header_that_breaks_every_page_is_not_a_hole_of_each_page():
    sys.path.insert(0, str(Path(__file__).parent.parent / "benchmarks"))
    from score import score

    truth = {"holes": [["page", "/p1", ["sqli-error"]], ["header", "header:", ["sqli-error"]]]}
    everywhere = [finding(where=f"GET /p{n} [header:User-Agent]") for n in range(6)]
    assert [x[:6] for x in score(truth, everywhere)[0]] == ["header"]
    assert len(score(truth, [*everywhere, finding(where="GET /p1 [query:q]")])[0]) == 2


@pytest.mark.parametrize(("sql", "state"), [
    ("SELECT * FROM t WHERE a='{m}'\"`;$({m}'", "code"), ("SELECT * FROM t WHERE a='{m}\\'\\\"`;$({m}'", "data"),
    ("SELECT * FROM t WHERE a='{m}''\"`;$({m}'", "data"), ("SELECT * FROM t WHERE a=1{m}'\"`;$({m}", "code"),
    ("SELECT * FROM t WHERE a='{m}{m}'", "data"), ("SELECT * FROM t WHERE a=\"{m}'\"`;$({m}\"", "code"),
    ("SELECT * FROM t WHERE a=\"{m}''`;$({m}\"", "data"), ("SELECT * FROM t WHERE a='{m}", ""),
    ("SELECT 'it''s' /* it's */, '{m}''\"`;$({m}'", "data"),
    ("SELECT 1 WHERE a LIKE '%../tmp/{m}%' OR b LIKE '%../tmp/{m}%'", ""), ("SELECT * FROM t WHERE a=../tmp/{m}", "code"),
    ("SELECT 1 WHERE a LIKE '%tmp/{m}%' OR b LIKE '%tmp/{m}%'", "")])
def test_an_input_is_data_only_while_it_stays_in_its_literal(sql, state):
    from rpscan.inside import sql_state

    assert sql_state(sql.replace("{m}", "rpi01234567"), "rpi01234567") == state


@pytest.mark.parametrize(("command", "state"), [
    ("ping {m}'\"`;$({m}", "code"), ("ping '{m}'\\''\"`;$({m}'", "data"), ("ping {m}\\'\\\"\\`\\;\\$\\({m}", "data"),
    ("ping \"{m}'\"`;$({m}\"", "code"), ("ping {m}{m}", "data")])
def test_an_input_is_data_only_while_the_shell_keeps_it_in_one_word(command, state):
    from rpscan.inside import shell_state

    assert shell_state(command.replace("{m}", "rpi01234567"), "rpi01234567") == state


def test_reading_what_the_target_did():
    from rpscan.inside import read

    m = "rpi01234567"
    sql = f"SELECT * FROM t WHERE a='{m}'\\\"`;$({m}'"
    size = len(sql) - 1 + 1
    mysql = f'12 write(3<UNIX-STREAM:[1->2]>, "\\{size:o}\\0\\0\\0\\3{sql}", 9) = 9'.encode()
    assert [x[:3] for x in read(mysql)] == [("sql", m, "code")]
    assert read(f'12 write(3</var/log/a.log>, "{sql}", 9) = 9'.encode()) == []
    assert read(f'12 write(3<TCP:[1->2]>, "HTTP/1.1 200 OK {sql}", 9) = 9'.encode()) == []
    pg = f'9 sendto(4<TCP:[1->2]>, "P\\0\\0\\0\\35\\0SELECT $1::text\\0\\0\\1\\0\\0\\0\\31B\\0\\0\\0\\40{m}", 9, 0, NULL, 0) = 9'
    assert [x[:3] for x in read(pg.encode())] in ([], [("sql", m, "data")])
    assert [x[:3] for x in read(f'7 execve("/bin/sh", ["sh", "-c", "ping {m}\'\\"`;$({m}"], 0x7 /* 1 vars */) = 0'.encode())] \
        == [("cmd", m, "code")]
    assert [x[:3] for x in read(f'7 open("/var/www/pages/../../../tmp/{m}.php", O_RDONLY) = -1 ENOENT'.encode())] \
        == [("file", m, "code")]
    assert [x[:3] for x in read(f'7 openat(AT_FDCWD, "/var/lib/sessions/{m}", O_RDONLY) = -1'.encode())] == [("file", m, "data")]
    lite = f'7 write(-1, "rp-sqlite:SELECT * FROM t WHERE a=\'{m}\'\\"`;$({m}\'", 60) = -1 EBADF'
    assert [x[:3] for x in read(lite.encode())] == [("sql", m, "code")]


def test_a_login_form_below_a_redirect_is_still_a_login():
    class Php:
        def send(self, *a, **k):
            return Response(302, [("Location", "member.php"), ("Set-Cookie", "s=1"), ("Content-Type", "text/html")],
                            b'<form action="login.php"><input type="password"></form>', 0)

    account = Account("a", Req("POST", "/login.php", body={"user": "a", "password": "b"}, kind="form"))
    assert account.enter(Php())[0] is not None


@pytest.mark.parametrize(("server", "read"), [("Apache/2.4", 9), ("gunicorn", 3)])
def test_numbered_folders_are_different_pages_and_numbered_records_are_not(server, read):
    from rpscan.engine import Scan

    seen = []

    class Site:
        base, deadline = "http://t", float("inf")

        def send(self, method, path, session=None, *_a, **_k):
            if path.endswith("/"):
                seen.append(path)
                return Response(200, [("Content-Type", "text/html")], b"<p>x</p>", 0)
            return Response(301, [("Location", "http://t" + path + "/"), ("Server", server)], b"", 0)

    scan = Scan(Site(), Surface(), None, {"canary": {}, "seconds": 60}, print)
    scan.each_page = lambda fn, items: None
    scan.skim(None, [f"/lesson-{n}" for n in range(1, 10)], {})
    assert len(set(seen)) == read


@pytest.mark.parametrize(("name", "kind", "value"), [
    ("startDate", "", "2024-01-01"), ("due_date", "", "2024-01-01"), ("when", "date", "2024-01-01"),
    ("transferAmount", "", 1), ("update", "", "rptest"), ("candidate", "", "rptest")])
def test_empty_boxes_get_a_value_the_program_can_read(name, kind, value):
    from rpscan.surface import guess

    assert guess(name, kind) == value


def test_the_choice_of_the_page_is_an_input_even_when_the_plain_address_was_seen_first():
    s = Surface()
    s.add(Req("GET", "/index.jsp"))
    links = [f"/index.jsp?content={n}.htm" for n in ("a", "b", "c", "d")]
    s.find_routes(links)
    for to in links:
        s.add_url("GET", to)
    assert s.reqs["GET /index.jsp"].query == {"content": "a.htm"}


def test_an_address_that_a_script_completes_is_read():
    s = Surface()
    read_page(s, "http://t", "/status.jsp", '<script>x.open("GET","util/check.jsp?HostName=" + h); '
              'y.open("GET", "http://other/x?q=" + h)</script>')
    assert list(s.reqs) == ["GET /util/check.jsp"]
    assert s.reqs["GET /util/check.jsp"].query == {"HostName": "rptest"}


class Bank:
    """A transfer form. SAFE looks at the amount and at whose account it is."""
    base = "http://t"
    owns: ClassVar = {"a": ("100", "101"), "b": ("200", "201")}

    def __init__(self, safe):
        self.safe = safe

    def send(self, method, path, session=None, headers=None, body=None, *_a, **_k):
        mine = self.owns[session.name]
        if method == "GET":
            options = "".join(f'<option value="{x}">{x}</option>' for x in mine)
            page = f'<form method="post" action="/pay"><select name="source">{options}</select><input name="amount"></form>'
            return Response(200, [("Content-Type", "text/html")], page.encode(), 0)
        f = dict(parse_qsl(body.decode()))
        good = f["source"] in (mine if self.safe else sum(self.owns.values(), ())) and re.fullmatch(
            r"\d+" if self.safe else r"-?\d+", f["amount"])
        text = f"sent {f['amount']} from {f['source']}" if good else f"refused {f['amount']} from {f['source']}"
        return Response(200, [("Content-Type", "text/html")], text.encode(), 0)


@pytest.mark.parametrize("safe", [False, True])
def test_someone_elses_account_and_a_negative_amount_in_a_form(safe):
    from rpscan import access

    class Scan:
        client = Bank(safe)

        def users(self):
            return [SimpleNamespace(name=n, session=Session(n), get=lambda c, n=n: Session(n)) for n in "ab"]

        def me(self):
            return Session("a")

        def where(self, r, p):
            return f"{r.key} {p[1]}"

        def mark(self, *a):
            pass

        def found(self, check, *a, **k):
            self.found_ids.append(check)

    scan = Scan()
    scan.found_ids = []
    r = Req("POST", "/pay", body={"source": "100", "amount": "1"}, kind="form", page="/pay")
    access.chosen_idor(scan, r)
    access.negative_form(scan, r)
    assert scan.found_ids == ([] if safe else ["idor-write", "negative-number"])


def test_paying_into_someone_elses_account_is_what_a_transfer_is_for():
    from rpscan.access import RECEIVER

    assert [k for k in ("toAccount", "to_account", "recipient", "to", "total", "token", "fromAccount")
            if RECEIVER.search(k)] == ["toAccount", "to_account", "recipient", "to"]


@pytest.mark.parametrize("deletes", [True, False])
def test_a_button_that_sends_nothing_is_forged_only_if_it_does_something(deletes):
    from rpscan import access

    class Site:
        base = "http://t"

        def send(self, method, path, session=None, *_a, **_k):
            text = "log in" if not session else "all gone" if deletes and method == "POST" else "a page"
            return Response(200, [("Content-Type", "text/html")], text.encode(), 0)

    me, found = Session("a", cookies={"s": "1"}), []
    user = SimpleNamespace(name="a", get=lambda c: me, enter=lambda c: (me, Response(200, [], b"", 0)))
    scan = SimpleNamespace(client=Site(), users=lambda: [user], where=lambda r: r.key, mark=lambda *a: None,
                           safe=lambda: [Req("POST", "/clear", body={}, kind="form")],
                           found=lambda check, *a, **k: found.append(check))
    access.csrf(scan)
    assert found == (["csrf"] if deletes else [])


@pytest.mark.parametrize(("page", "real"), [
    ("<li>canary.txt</li>", True), ("running: GET /x?f=..%2Fsrv%2Frp-1%2Fcanary.txt", False),
    ("running: /srv/rp-1/canary.txt", False)])
def test_a_folder_is_listed_only_if_the_name_stands_by_itself(page, real):
    from rpscan.injection import folder_listed

    found = []
    scan = SimpleNamespace(client=None, canary={"text_path": "/srv/rp-1/canary.txt"}, me=lambda: None,
                           found=lambda check, *a, **k: found.append(check))
    r = SimpleNamespace(show=lambda *a, **k: "", send=lambda c, me, p, v: Response(
        200, [], b"" if v.endswith("-none") else page.encode(), 0))
    assert bool(folder_listed(scan, r, ("query", "f"), "GET /x")) is real
    assert bool(found) is real


class Wizard:
    """Three questions that must be answered in this order. Every visit is counted by its cookie."""
    base, deadline = "http://t", float("inf")

    def __init__(self, strict=True):
        self.strict, self.at = strict, {}

    def send(self, method, path, session=None, headers=None, body=None, *_a, **_k):
        me, new = (session.cookies.get("v") if session else None), []
        if me is None:
            me = f"v{len(self.at)}"
            new = [("Set-Cookie", f"v={me}")]
        step = dict(parse_qsl(path.partition("?")[2])).get("step", "")
        sent = dict(parse_qsl((body or b"").decode()))
        order = ["", "a", "b", "c"]
        if self.strict and step != "" and self.at.get(me) != order[order.index(step) - 1]:
            return Response(200, [("Content-Type", "text/html"), *new], b"<p>please start over</p>", 0)
        self.at[me] = step
        text = {"": '<a href="/ask?step=a">next</a>', "a": '<form method="post" action="/ask?step=b"><input name="age"></form>',
                "b": '<form method="post" action="/ask?step=c"><input name="mail"><input type="hidden" name="n" value="7"></form>',
                "c": f"thanks {sent.get('mail')} {sent.get('n')}"}[step]
        return Response(200, [("Content-Type", "text/html"), *new], text.encode(), 0)


@pytest.mark.parametrize("strict", [True, False])
def test_a_step_is_reached_through_the_steps_before_it(strict):
    from rpscan import flow

    site, surface = Wizard(strict), Surface()
    surface.pages = ["/ask"]
    scan = SimpleNamespace(client=site, surface=surface, job={"seconds": 600}, users=list, deny={"write"}, lock=threading.RLock(),
                           pool=lambda fn, items, workers=1: [fn(scan, *x) for x in items])
    flow.find(scan)
    if not strict:  # it can be sent at once: no need to walk
        assert not surface.steps
        return
    last = surface.steps["POST /ask?step=c (4번째 단계)"]
    assert [r.build()[1] for r in last.before] == ["/ask", "/ask?step=a", "/ask?step=b"]
    assert last.send(site, None, ("body", "mail"), "<rp>").text == "thanks <rp> 7"


def test_a_form_field_that_holds_json_is_attacked_inside():
    from rpscan.surface import Surface, from_browser_request
    surface = Surface()
    surface.add(Req("POST", "/contact", body={"name": "", "note": ""}, kind="form", source="page"))
    from_browser_request(surface, "http://x", "POST", "http://x/contact", "data=%7B%22name%22%3A%22a%22%7D",
                         "application/x-www-form-urlencoded", {"x-requested-with": "XMLHttpRequest"})
    r = surface.reqs["POST /contact"]
    assert r.points() == [("body", "data.name")]
    _, _, headers, body = r.build(("body", "data.name"), "b'")
    assert body == b"data=%7B%22name%22%3A+%22b%27%22%7D" and headers["X-Requested-With"] == "XMLHttpRequest"


def test_a_recorded_visit_reads_its_one_time_values_again():
    from rpscan.flow import Step, hops_of

    class Shop:
        base = "http://x"

        def __init__(self):
            self.n, self.sent = 0, []

        def send(self, method, path, session=None, headers=None, data=None, *_):
            self.sent.append((method, path, data))
            self.n += 1
            page = f'<b data-token="token-{self.n:06}">' if method == "GET" else ""
            return Response(200, [("content-type", "text/html")], page.encode(), 0.1)

    form = "application/x-www-form-urlencoded"
    shop = Shop()
    log = [("GET", "/cart", "", {}, "", '<b data-token="token-recorded">'),
           ("POST", "/ship", form, {}, "to=here&key=token-recorded", ""), ("GET", "/done", "", {}, "", "")]
    cart, ship, done = hops_of(shop, log)
    assert ship.grabs == {"key": '<b data-token="'}
    step = Step("POST", "/ship", body=ship.body, kind="form", source="request", grabs=ship.grabs, before=(cart,), after=(done,))
    answer = step.send(shop, None, ("body", "to"), "x")
    assert shop.sent[1] == ("POST", "/ship", b"to=x&key=token-000001")
    assert "token-000003" in answer.text and step.seen.later[0][0] == "/done"


def test_a_password_generator_is_no_login():
    from rpscan.flow import doors
    from rpscan.surface import Surface
    surface = Surface()
    surface.add(Req("GET", "/make", query={"username": "a", "password-generator-submit-button": "Make"}, source="page"))
    surface.add(Req("POST", "/part", body={"username": "", "password": ""}, kind="form", source="page"))
    scan = SimpleNamespace(surface=surface, accounts=[])
    assert [d[0].key for d in doors(scan)] == ["POST /part"]


def test_a_filled_form_is_also_sent_with_only_the_choice():
    from rpscan.engine import Scan
    r = Req("POST", "/find", body={"item": "1", "search": "rptest rptest"}, kind="form")
    scan = SimpleNamespace(baseline=lambda x: Response(200, [], str(x.body).encode(), 0))
    assert [x.body for x in Scan.filled(scan, r)] == [{"item": "1", "search": ""}]


def _records(open_to_all):
    from rpscan import access
    from rpscan.surface import Surface
    surface = Surface()
    surface.pages += ["/orders", "/orders/71"]
    found = []

    def send(method, path, who=None, **_):
        name = who and who.name
        text = "home"
        if path == "/orders":
            text = '<a href="/orders/71">71</a> mine' if name == "a" else "nothing yet"
        elif path == "/orders/71":
            text = 'ships to Hangang road <a href="/orders/71">print</a>' if name == "a" or (open_to_all and name) else "denied"
        return Response(200, [("Content-Type", "text/html")], text.encode(), 0)

    users = [SimpleNamespace(name=n, ids={}, get=lambda c, n=n: SimpleNamespace(name=n)) for n in "ab"]
    scan = SimpleNamespace(users=lambda: users, surface=surface, own=list, mark=lambda *a: None,
                           client=SimpleNamespace(base="http://t", send=send), found=lambda *a: found.append(a[:2]))
    access.linked_idor(scan)
    return found


def test_an_order_is_tried_by_an_account_that_has_none():
    assert _records(True) == [("idor-read", "GET /orders/{orders_id} [path:orders_id]")]
    assert _records(False) == []


def test_only_a_script_that_draws_makes_a_box_its_own():
    from rpscan.surface import drawing
    assert drawing("<script>var a = 1</script><p>innerHTML</p>") == ""
    assert drawing("<script>x</script><script>d.innerHTML = v</script>") == "d.innerHTML = v"


def test_waits_while_everybody_is_sent_to_the_installer():
    from rpscan.engine import Scan
    answers = [Response(302, [("Location", "/install")], b"", 0)] * 3 + [Response(200, [], b"shop", 0)] * 5
    scan = SimpleNamespace(client=SimpleNamespace(send=lambda *a: answers.pop(0)))
    Scan.settle(scan, pause=0)
    assert len(answers) == 3


def test_never_keeps_a_request_that_deletes():
    from rpscan.surface import Surface
    surface = Surface()
    surface.add(Req("POST", "/admin/users/", body={"action": "delete_selected", "post": "yes"}, kind="form"))
    surface.add(Req("POST", "/users", body={"_method": "DELETE"}, kind="form"))
    surface.add(Req("POST", "/news/", body={"action": "publish", "text": "how to delete a file"}, kind="form"))
    assert list(surface.reqs) == ["POST /news/"]


def test_reading_requests_leave_time_for_forms():
    import time

    from rpscan.injection import halves
    scan, order = SimpleNamespace(until=time.time() + 1, cut=0), []

    def pool(fn, those):
        for x in those:
            if time.time() > scan.until:
                scan.cut += 1
            else:
                fn(x)

    def slow(x):
        order.append(x)
        time.sleep(0.3)

    scan.pool = pool
    halves(scan, [(slow, ["a", "b", "c", "d"])], [(order.append, ["form"])])
    assert order[:3] == ["a", "b", "form"]
    assert order[3] == "a"  # and the rest of the time goes to what was left out


def test_a_busy_database_is_not_an_injection():
    from rpscan.injection import SQL_ERRORS
    assert not SQL_ERRORS.search('"small":"public/app/plugins/datasource/mysql/img/mysql_logo.svg"')
    assert SQL_ERRORS.search("Warning: mysql_fetch_array() expects") and SQL_ERRORS.search("mysqli_sql_exception: x")
    assert not SQL_ERRORS.search("SQLSTATE[HY000]: General error: 5 database is locked in x.php")
    assert SQL_ERRORS.search('SQLSTATE[HY000]: General error: 1 near "q": syntax error')


def test_a_refusal_with_http_200_is_a_refusal():
    from rpscan.access import refusal
    assert refusal({"status": "error", "msg": "Unauthorized operation", "data": None})
    assert not refusal({"status": "ok", "data": [{"id": 1, "name": "kim"}]})
    assert not refusal({"users": [{"id": 1}], "message": "ok"})


def test_a_placeholder_is_not_a_private_key():
    from rpscan.config import KEYS
    key = dict(KEYS)["개인 키"]
    assert not re.search(key, 'placeholder:"Begins with -----BEGIN RSA PRIVATE KEY-----",onChange:o("tlsClientKey"),a:1')
    assert re.search(key, r"-----BEGIN PRIVATE KEY-----\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ" + r"\n")
    assert re.search(key, "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n" + "A" * 64)


def test_addresses_built_by_older_tools_and_a_common_front_are_read():
    from rpscan.jsapi import bases
    got = calls('function f(e,t){return fetch("".concat(N,"/api/get-things?owner=").concat(e,"&field=").concat(t),{method:"GET"})}')
    assert [(r.path, set(r.query)) for r in got] == [("/api/get-things", {"owner", "field"})]
    assert bases('const a=x.create({baseURL:`${G}/api/v1`,headers:{}})') == {"/api/v1"}
    assert bases('x.create({baseURL:"".concat(h,"/rest")})') == {"/rest"}
    assert bases('{baseURL:"https://other.example/"}') == set()


@pytest.mark.parametrize("location, away", [
    ("//rp-evil.example/", True), ("/\\rp-evil.example/", True), ("/rp/../\\rp-evil.example/", False),
    ("/\t/rp-evil.example/", True), ("http://rp-evil.example/", True), ("/?to=//rp-evil.example/", False),
    ("/rp/rp-evil.example/", False), ("/rp-evil.example/", False), ("/login", False)])
def test_where_a_browser_really_goes(location, away):
    from rpscan.injection import leaves
    assert leaves(location) == away


def test_files_named_in_answers_show_their_folders():
    from rpscan.injection import file_folders
    s = Surface()
    s.learn([{"img": "public/plugins/list/img/a.svg"}, {"img": "public/plugins/news/b.png"}, {"img": "public/plugins/text/b.png"}])
    got = file_folders(s.files)
    assert "/public/plugins/list" in got and "/public/plugins/news" in got and "/public/plugins/text" not in got


def test_a_number_before_an_ending_is_a_record():
    assert template("/export/17.pdf") == ("/export/{export_id}.pdf", {"export_id": "17"})
    assert template("/uml/SyfFKj2rKt3CoKnELR1Io4ZDoSa7") == ("/uml/{uml_id}", {"uml_id": "SyfFKj2rKt3CoKnELR1Io4ZDoSa7"})
    assert template("/img/17.png") == ("/img/17.png", {})


def test_folders_of_plugins_come_from_the_list_of_plugins():
    from types import SimpleNamespace

    from rpscan.injection import extension_folders
    answers = {"/api/plugins": [{"id": "alertlist", "name": "Alert list"}, {"id": "../x"}], "/api/users": [{"id": "kim"}]}
    scan = SimpleNamespace(
        surface=SimpleNamespace(reqs={p: Req("GET", p) for p in answers}),
        me=lambda: None, client=SimpleNamespace(send=lambda m, path, s: SimpleNamespace(json=lambda: answers[path])))
    assert extension_folders(scan, ["", "/public"]) == ["/plugins/alertlist", "/public/plugins/alertlist"]


def test_a_token_the_form_gave_is_kept_when_we_save_something():
    from types import SimpleNamespace

    from rpscan.access import create_own
    sent = []
    r = Req("POST", "/new-entry", body={"entry[url]": "http://example.com/", "entry[_token]": "abc"}, renew=("entry[_token]",))
    r.send = lambda client, s, body: sent.append(body) or SimpleNamespace(
        ok=False, status=302, header=lambda k: "/", json=lambda: None)
    scan = SimpleNamespace(deny=set(), safe=lambda: [r], client=None)
    marks = create_own(scan, SimpleNamespace(get=lambda c: None), {})
    assert set(sent[0]) == {"entry[url]"} and sent[0]["entry[url]"].startswith("http://example.com/rps") and len(marks) == 1


def test_a_lone_administrator_is_used_for_the_ordinary_attacks():
    from types import SimpleNamespace

    from rpscan.engine import Scan
    scan = Scan.__new__(Scan)
    scan.client = None
    boss, user = (SimpleNamespace(role=x, get=lambda c, x=x: x) for x in ("admin", "user"))
    scan.accounts = [boss]
    assert scan.me() == "admin" and scan.users() == []
    scan.accounts = [boss, user]
    assert scan.me() == "user"
    scan.accounts = []
    assert scan.me() is None


@pytest.mark.parametrize(("body", "code"), [
    ("f([['http://'+alert(1)+'.example',3]])", True), ("f([['http://\\'+alert(1)+\\'.example',3]])", False),
    ('f([["http://\'+alert(1)+\'.example",3]])', False), ("x = a.replace(/'/g, ''); f('it is \"+alert(1)+\"')", False),
    ("// it's\nf('a'+alert(1)+'b')", True), ("/* '+alert(1)+' */", False)])
def test_a_value_is_code_only_outside_of_texts(body, code):
    from rpscan.trust import as_code
    assert as_code(f"<p>alert(1)</p><script>{body}</script>", "alert(1)") == code


def test_our_own_accounts_are_not_locked_behind_a_second_step():
    from rpscan.surface import DANGER
    for path in ("/config/otp/app", "/user/2fa/setup", "/api/enable-2fa", "/settings/two_factor/enable", "/mfa/email"):
        assert DANGER.search(path), path
    for path in ("/api/verify-otp", "/login/otp", "/hotpot/apps", "/laptop/app", "/2fa/verify"):
        assert not DANGER.search(path), path


def test_empty_filters_in_an_address_are_attacked_filled_too():
    from rpscan.engine import Scan
    scan = Scan.__new__(Scan)
    scan.baseline = lambda r: Response(200, [], str(sorted(r.query.items())).encode(), 0)
    r = Req("GET", "/users", query={"field": "", "value": "", "page": "1"})
    [x] = scan.filled(r)
    assert x.filled and x.query["field"] and x.query["value"] and x.query["page"] == "1" and r.query["field"] == ""
    assert scan.filled(Req("GET", "/users", query={"page": "1"})) == []


def test_the_examples_in_an_api_description_are_not_leaked_data():
    from rpscan.access import exposure
    people = [{"email": f"{n}@mail.com"} for n in "abc"]
    found = []
    for data in ({"openapi": "3.0.1", "paths": {"/users": {"example": people}}}, {"users": people}):
        r = Req("GET", "/x.json")
        r.send = lambda client, data=data: Response(200, [("Content-Type", "application/json")], json.dumps(data).encode(), 0)
        exposure(SimpleNamespace(client=None, where=lambda r: "GET /x.json", mark=lambda *a: None,
                                 found=lambda *a, **k: found.append(a[0])), r)
    assert found == ["data-exposure"]


def test_a_program_chosen_by_two_words_is_a_request_of_its_own():
    s = Surface()
    s.add(Req("GET", "/", query={"c": "user", "a": "create", "id": "3"}))
    s.add(Req("GET", "/", query={"c": "feed", "a": "list"}))
    s.add(Req("GET", "/", query={"controller": "rptest", "action": "3"}))
    keys = {r.key: r.query for r in s.reqs.values()}
    assert keys["GET /?c=user&a=create"] == {"id": "3"} and "GET /?c=feed&a=list" in keys and "GET /" in keys


def test_what_the_programs_own_function_sends_is_read():
    from rpscan.jsapi import wrapped
    got = wrapped('send("/api/tag/rename",{old:a,new:b},f);send("/api/tag/list",{},f);fetch("/api/x",{method:"GET"})')
    assert {r.key: set(r.body or {}) for r in got} == {"POST /api/tag/rename": {"old", "new"}, "POST /api/tag/list": set()}
    assert wrapped('get("/api/a");get("/api/b");get("/api/c")') == []


@pytest.mark.parametrize(("path", "body", "kept"), [
    ("/api/backup", b"PK\x03\x04rest", True), ("/files/theme.zip", b"PK\x03\x04rest", False), ("/api/backup", b"<html>", False)])
def test_a_copy_of_the_data_is_told_from_other_archives(path, body, kept):
    from rpscan.access import archive
    assert bool(archive(Response(200, [], body, 0), path)) == kept


def test_only_a_calculating_database_tells_the_sums_apart():
    from rpscan.injection import sums
    assert sums("x' AND 12=12-- ") == ("x' AND 12=19-7-- ", "x' AND 12=19-8-- ")
    assert sums("5 AND 12=12") == ("5 AND 12=19-7", "5 AND 12=19-8")


def test_translated_words_are_not_secrets():
    from rpscan.access import secrets_in
    words = {f"key{n}": "some words here" for n in range(70)}
    assert secrets_in({**words, "password": "Password"}) == []
    nested = {"data": {"lang": "en", "words": {**{w: w.title() for w in "abcdefghijklmnopqrstuvwxyz"}, "Password": "Password"}}}
    assert secrets_in(nested) == []
    assert secrets_in({"db": {"password": "hunter2"}, "secret": "****"}) == ["password"]


@pytest.mark.parametrize(("extra", "query"), [("size", {"type": "2", "size": "rptest"}), (None, {})])
def test_a_kind_of_picture_may_take_other_parameters(monkeypatch, extra, query):
    from rpscan import params

    def send(r, client, session=None, **kw):
        body = "<svg><b>x</b></svg>" if extra and r.query.get("type") == "2" else "<svg/>"
        return Response(200, [("Content-Type", "image/svg+xml")], body.encode(), 0)
    monkeypatch.setattr(Req, "send", send)
    monkeypatch.setattr(params, "probe", lambda scan, r, known: ["size"] if r.query.get("type") == "2" else [])
    r = Req("GET", "/icon")
    scan = SimpleNamespace(client=None, me=lambda: None, base_cache={}, baseline=lambda r: r.send(None))
    params.kinds(scan, r, ["size"])
    assert set(r.query) == set(query) and r.query.get("type") == query.get("type")


def test_an_address_field_is_attacked_even_if_the_normal_request_never_answers(monkeypatch):
    from rpscan import injection
    got = []
    mute, other = Req("POST", "/import", body={"url": "x", "note": "y"}, kind="json"), Req("GET", "/list", query={"q": "1"})
    scan = SimpleNamespace(deny=set(), safe=lambda: [mute, other], baseline=lambda r: Response(0 if r is mute else 200, [], b"", 0),
                           pool=lambda fn, items: got.extend((fn.__name__, r.path, p[1]) for r, p in items))
    injection.telling(scan, [(other, p) for p in other.points()])
    assert got == [("ssrf", "/import", "url")]


def test_a_second_record_with_its_own_name_shows_its_page():
    from rpscan.flow import made
    sent = []
    r = Req("POST", "/project/save", body={"name": "rptest", "is_private": "1", "csrf": "t"}, kind="form", renew=("csrf",))

    def send(client, session, body):
        sent.append(body)
        return Response(302, [("Location", "/project/12")], b"", 0)
    r.send = send
    scan = SimpleNamespace(surface=SimpleNamespace(reqs={r.key: r}, pages={"/": 1}), me=lambda: None,
                           client=SimpleNamespace(base="http://t"))
    assert made(scan, 5) == ["/project/12"]
    assert sent[0]["name"] != "rptest" and sent[0]["is_private"] == "0" and "csrf" not in sent[0]


def test_a_form_that_gives_a_role_is_not_filled_with_our_own_number():
    from rpscan.engine import Scan
    s = Surface()
    read_page(s, "http://t", "/p", '<form method="post" action="/add"><input type="hidden" name="user_id">'
              '<input type="hidden" name="team_id" value="7"><input name="name"><select name="role"><option value="m">m</option></select></form>'
              '<form method="post" action="/note"><input type="hidden" name="user_id"><input name="text"></form>')
    assert s.reqs["POST /add"].body == {"user_id": "", "team_id": "7", "name": "rptest", "role": "m"}
    assert s.reqs["POST /note"].body["user_id"] != ""
    scan = Scan.__new__(Scan)
    scan.baseline = lambda r: Response(200, [], str(r.body).encode(), 0)
    assert all(x.body["user_id"] == "" for x in scan.filled(s.reqs["POST /add"]))


def test_an_optional_value_that_no_word_fits_is_left_out():
    from rpscan.engine import Scan
    r = Req("POST", "/import", query={"group_id": 1, "page": 1}, body={"url": "u"}, kind="json", source="openapi")

    def send(self, client, session=None, **kw):
        bad = {"detail": [{"loc": ["query", "group_id"], "msg": "not a uuid"}]}
        return Response(422, [], json.dumps(bad).encode(), 0) if "group_id" in self.query else Response(500, [], b"", 0)
    scan = Scan.__new__(Scan)
    scan.lock, scan.base_cache, scan.client, scan.me = threading.Lock(), {}, None, lambda: None
    old, Req.send = Req.send, send
    try:
        assert scan.baseline(r).status == 500 and r.query == {"page": 1}
    finally:
        Req.send = old


@pytest.mark.parametrize("safe", [True, False])
def test_a_column_name_that_leaves_its_quotes(safe, monkeypatch):
    from rpscan import injection
    r, found = Req("POST", "/find", body={"column": "rptest"}, kind="form"), []

    def send(self, client, session, p, value):
        broken = '"' in value and not safe
        said = 'near "z": syntax error' if broken else f"no such column: {value}"
        return Response(200, [], f"SQLSTATE[HY000]: {said}".encode(), 0)
    monkeypatch.setattr(Req, "send", send)
    scan = SimpleNamespace(baseline=lambda r: Response(200, [], b"", 0), where=lambda r, p: "x", me=lambda: None,
                           reach=lambda *a: None, client=None, found=lambda *a: found.append(a[0]))
    injection.sqli_error(scan, r, ("body", "column"))
    assert found == ([] if safe else ["sqli-error"])


@pytest.mark.parametrize("safe", [True, False])
def test_an_error_about_a_column_is_laid_to_the_field_that_names_it(safe, monkeypatch):
    from rpscan import injection
    found = []

    def send(self, client, session=None, point=None, value=None, **kw):
        body = {**self.body, point[1]: value}
        if "'" not in body["role"]:  # the statement is only reached with a new role
            return Response(200, [], b"done", 0)
        broken = '"' in body["column"] and not safe
        said = 'near "z": syntax error' if broken else f"table users has no column named {body['column']}"
        return Response(500, [], f"SQLSTATE[HY000]: {said}".encode(), 0)
    monkeypatch.setattr(Req, "send", send)
    r = Req("POST", "/add", body={"column": "rptest", "role": "member"}, kind="form")
    scan = SimpleNamespace(baseline=lambda r: Response(200, [], b"", 0), where=lambda r, p: p[1], me=lambda: None,
                           reach=lambda *a: None, client=None, found=lambda *a: found.append(a[1]))
    injection.sqli_error(scan, r, ("body", "role"))
    assert found == ([] if safe else ["column"])


@pytest.mark.parametrize(("name", "own"), [("role", True), ("language", True), ("is_ldap_user", True), ("disable_login_form", True),
                                           ("color", False), ("notifications", False), ("project_id", False)])
def test_choices_that_would_take_away_our_own_rights(name, own):
    source = (Path(ruleproof.__file__).parent / "box/rpscan/browser.py").read_text(encoding="utf-8")  # needs a browser to import
    pattern = re.search(r'^OWN = re\.compile\(r"(.*)"\)$', source, re.MULTILINE).group(1)
    assert bool(re.search(pattern, name)) == own


def test_a_scenario_sends_a_file():
    from rpscan.engine import make_req
    r = make_req({"post": "/convert", "files": {"doc": {"name": "a.md", "type": "text/markdown", "text": "# hi"}}})
    _, _, headers, data = r.build()
    assert headers["Content-Type"].startswith("multipart/form-data") and b'name="doc"; filename="a.md"' in data and b"# hi" in data


# -- what the second set of sealed programs taught


def test_answers_with_nothing_in_them_are_not_admin_data():
    from rpscan.access import empty, refusal
    assert refusal({"response": {"result": "error", "message": "Please use the /api/v2 endpoint.", "data": {}}})
    assert not refusal({"response": {"result": "success", "data": {"users": [1]}}})
    assert empty({"responseHeader": {"status": 0, "QTime": 121}})
    assert empty({"userId": "anonymous", "source": "default", "roles": ["nx-anonymous"]})
    assert not empty({"users": [{"name": "guest"}, {"name": "kim"}]}) and not empty({"id": 4, "name": "kim"})
    assert not empty([1]) and not empty({"status": 0, "smtp_host": "mail"})


def test_jquery_calls_are_forms():
    r = calls('go=function(){return u.default.ajax({type:"POST",url:SET.baseHref+"checkValid",'
              'data:{document:m.getValue()}}).done(f)}')
    assert [(x.key, x.kind, list(x.body)) for x in r] == [("POST /checkValid", "form", ["document"])]
    r = calls('$.ajax({type:"POST",url:"/api/save",contentType:"application/json",data:JSON.stringify({a:1})})')
    assert [(x.key, x.kind) for x in r] == [("POST /api/save", "json")]


def test_openapi_uploads_and_moments():
    s = Surface()
    from_openapi({"paths": {"/convert": {"post": {"requestBody": {"content": {"multipart/form-data": {"schema": {"properties": {
        "doc": {"type": "string", "format": "binary"}, "more": {"type": "array", "items": {"type": "string", "format": "binary"}},
        "zoom": {"type": "integer"}}}}}}}},
        "/task": {"put": {"requestBody": {"content": {"application/json": {"schema": {"properties": {
            "created": {"type": "string"}, "done_at": {"type": "string"}, "title": {"type": "string"}}}}}}}}}}, s)
    up, task = s.reqs["POST /convert"], s.reqs["PUT /task"]
    assert set(up.files) == {"doc", "more"} and up.body == {"zoom": 1}
    assert task.body == {"created": "2024-01-01T00:00:00Z", "done_at": "2024-01-01T00:00:00Z", "title": "rptest"}


def test_pages_that_show_an_api_name_its_document():
    from rpscan.surface import described
    pages = {"/swagger": Response(301, [("Location", "/swagger/index.html")], b"", 0),
             "/swagger/index.html": Response(200, [("Content-Type", "text/html")], b'<script src="./swagger-initializer.js"></script>', 0),
             "/swagger/swagger-initializer.js": Response(200, [], b'SwaggerUIBundle({ url: "../spec/shop.json?v=2", x: "https://a.example/b" })', 0)}
    client = SimpleNamespace(send=lambda m, p, s=None, **k: pages.get(p, Response(404, [], b"", 0)))
    assert described(client, None) == ["/spec/shop.json?v=2"]


class Records:
    """Projects that hold notes. The program checks the project, and forgets to check that the note is in it."""

    def __init__(self, careful):
        self.careful, self.projects, self.notes = careful, {}, {}

    def send(self, method, path, session=None, headers=None, body=None, *_, **__):
        who, parts, data = session, path.strip("/").split("/"), json.loads(body or b"{}")
        no = Response(404, [], b"", 0)
        if parts == ["projects"] and method == "POST" and data.get("title"):
            self.projects[len(self.projects) + 1] = who
            return self.say({"id": len(self.projects), **data})
        if parts[0] != "projects" or len(parts) < 3 or self.projects.get(int(parts[1])) != who:
            return no
        if len(parts) == 3 and method == "POST":
            self.notes[len(self.notes) + 1] = {**data, "id": len(self.notes) + 1, "project": int(parts[1])}
            return self.say(self.notes[len(self.notes)])
        note = self.notes.get(int(parts[3])) if len(parts) == 4 else None
        if not note or self.careful and note["project"] != int(parts[1]):
            return no
        if method == "PUT":
            note.update(data)
        return self.say(note)

    @staticmethod
    def say(data):
        return Response(200, [("Content-Type", "application/json")], json.dumps(data).encode(), 0)


@pytest.mark.parametrize("careful", [False, True])
def test_a_record_inside_another_users_record(careful):
    from rpscan import nested
    client, s, found = Records(careful), Surface(), set()
    for m, p, body in (("POST", "/projects", {"title": "rptest"}), ("POST", "/projects/{id}/notes", {"text": "rptest"}),
                       ("GET", "/projects/{id}/notes/{note}", None), ("PUT", "/projects/{id}/notes/{note}", {"text": "rptest"})):
        s.add(Req(m, p, {k: 1 for k in re.findall(r"{(\w+)}", p)}, {}, body, "json" if body else "", "openapi"))
    people = [SimpleNamespace(name=n, session=None, get=lambda c, n=n: n) for n in "ab"]
    scan = SimpleNamespace(client=client, surface=s, users=lambda: people, deny=set(), mark=lambda *a: None,
                           where=lambda r, p: f"{r.key} [{p[0]}:{p[1]}]", found=lambda check, where, *a: found.add((check, where)),
                           pool=lambda fn, xs: [fn(scan, *x) for x in xs])
    nested.run(scan)
    assert found == (set() if careful else {("idor-read", "GET /projects/{id}/notes/{note} [path:note]"),
                                            ("idor-write", "PUT /projects/{id}/notes/{note} [path:note]")})


@pytest.mark.parametrize("reads", [True, False])
def test_a_token_that_is_only_stored_proves_nothing(reads):
    """An invitation is saved under any new name; a program that reads the token takes no wrong one."""
    from rpscan import carried
    token, kept, found = "eyJhbGciOiJIUzI1NiJ9.eyJmIjoxfQ.c2ln", {"rp.not.atoken"}, []

    def send(client, t):
        if reads:
            return Response(200 if t.startswith("eyJ") else 400, [], b"file", 0)
        new = t not in kept
        kept.add(t)
        return Response(201 if new or t.startswith("eyJ") else 500, [], t.encode(), 0)

    scan = SimpleNamespace(client=None, mark=lambda *a: None, found=lambda *a: found.append(a), surface=Surface(), assets=set())
    carried.public_keys, keep = lambda *a: [], carried.public_keys
    try:
        carried.check(scan, Req("GET", "/file"), send, token, "GET /file [query:token]")
    finally:
        carried.public_keys = keep
    assert bool(found) is reads


def test_waits_when_the_target_limits_everything(monkeypatch):
    from rpscan import client
    now = {"open": False}
    monkeypatch.setattr(client.time, "sleep", lambda s: now.update(open=True))
    c = client.Client("http://x", 1000, 100)
    c._send = lambda *a, **k: Response(200 if now["open"] else 429, [], b"", 0)
    assert [c.send("GET", f"/{n}").status for n in range(3)] == [429] * 3  # it may be about these alone
    assert c.send("GET", "/last").status == 200 and c.paused


def test_a_request_that_takes_the_target_down_a_moment_later_is_left_out():
    c = Client("http://x", 10, 10)
    c.sent = {"GET /": 90, "GET /bad": 3}
    for _ in range(2):
        c._suspect({"GET /", "GET /bad"})
    assert not c.fragile
    c._suspect({"GET /", "GET /bad"})
    assert c.fragile == {"GET /bad"}


def test_a_switch_that_prints_sql_is_looked_for_on_every_address(monkeypatch):
    from rpscan import params

    def send(r, client, session=None, point=None, value=None, **kw):
        q = {**r.query, **({point[1]: value} if point else {})}
        text = "SELECT a FROM t WHERE b" if r.path == "/list" and q.get("debug") == "true" else "[]"
        return Response(200, [], text.encode(), 0)
    monkeypatch.setattr(Req, "send", send)
    found, reqs = [], {p: Req("GET", p) for p in ("/list", "/other")}
    scan = SimpleNamespace(client=None, me=lambda: None, mark=lambda *a: None, where=lambda r, p: f"{r.path} {p[1]}",
                           found=lambda check, where, *a: found.append((check, where)), surface=SimpleNamespace(reqs=reqs),
                           pool=lambda fn, items: [fn(scan, x) for x in items])
    params.switches(scan)
    assert found == [("debug-error", "/list debug")]


def test_a_record_that_refuses_is_replaced_by_one_that_answers(monkeypatch):
    from rpscan.engine import Scan

    def send(r, client, session=None, **kw):
        return Response(200 if r.query["project_id"] == "2" else 403, [], b"", 0)
    monkeypatch.setattr(Req, "send", send)
    r, other = Req("POST", "/members", {}, {"project_id": "3"}, {"name": "a"}, page="/project/3/members"), Req("GET", "/board", {}, {"project_id": "2"})
    scan = Scan.__new__(Scan)
    scan.surface, scan.client = SimpleNamespace(reqs={"a": r, "b": other}, values={}), None
    scan.me = lambda: None
    assert scan.other_record(r).ok and r.query["project_id"] == "2" and r.page == "/project/2/members"


@pytest.mark.parametrize(("page", "told"), [('<h1>Report</h1><p>total 12</p>', True),
                                            ('<form>Login <input name="p" type="password"></form>', False)])
def test_a_login_page_is_not_a_page_that_was_opened(page, told):
    from rpscan import access
    found = []

    def send(method, target, session=None, headers=None):
        if "token=test" in target and "nope" not in target:
            return Response(200, [("content-type", "text/html")], page.encode(), 0)
        return Response(403, [("content-type", "text/html")], b"no", 0)
    r = Req("GET", "/admin/report", {}, {}, None)
    r.send = lambda client: send("GET", "/admin/report")
    scan = SimpleNamespace(client=SimpleNamespace(send=send), where=lambda r: r.path, mark=lambda *a: None,
                           missing=Response(404, [], b"none", 0), found=lambda *a: found.append(a[0]))
    access.bypass(scan, r)
    assert found == (["access-bypass"] if told else [])


def test_a_host_header_that_every_page_trusts_is_told_five_times():
    from rpscan import injection
    from rpscan.engine import Scan
    scan = Scan.__new__(Scan)
    scan.lock, scan.findings, scan.tested, scan.log = threading.RLock(), {}, defaultdict(set), lambda *a: None
    scan.client, scan.me, scan.baseline = None, lambda: None, lambda r: Response(200, [], b"", 0)
    for n in range(9):
        r = Req("GET", f"/p{n}", {}, {}, None)
        r.send = lambda client, session, headers: Response(200, [], b'<a href="http://rp-evil.example/x">x</a>', 0)
        injection.host_header(scan, r)
    told = [f["proof"] for f in scan.findings.values()]
    assert len(told) == 5 and "다른 화면 4개" in told[0] and "다른 화면" not in "".join(told[1:])
