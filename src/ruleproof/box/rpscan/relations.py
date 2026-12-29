"""Records that belong to others through a chain: a day belongs to a plan, and the plan to a person.
A program that hides the plans of others may forget to hide what hangs on them."""

import json
import re
import secrets
import time

from .access import LIMIT, hide, objects
from .engine import LOGIN, REGISTER, clone
from .nested import IDS, TEXT
from .surface import DANGER, FILLED, guess

ROOM = 60  # collections


def plain(name):
    """slot_entry, slotEntryId and slot-entries are one word."""
    n = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(name)).lower().replace("-", "_")
    n = re.sub(r"_?(id|uuid|pk)$", "", n)
    n = re.sub(r"ies$", "y", n)
    return re.sub(r"(?<=[a-z]{2})s$", "", n).replace("_", "")


def collections(scan):
    """{plain name: (the request that makes one, the request that lists them)}"""
    out, reqs = {}, scan.surface.reqs
    for r in list(reqs.values()):
        if r.method != "POST" or r.path_params or r.files or r.kind not in ("json", "form") or r.gql \
                or any(x.search(r.path) for x in (LOGIN, REGISTER, DANGER)):
            continue
        show = reqs.get(f"GET {r.path}") or reqs.get(f"GET {r.path.rstrip('/')}") or reqs.get(f"GET {r.path}/")
        if show:
            out.setdefault(plain(r.path.rstrip("/").rsplit("/", 1)[-1]), (r, show))
        if len(out) >= ROOM:
            break
    return out


def complaints(data):
    """What an error message says about each field: {"day": ["This field is required."]} and its relatives."""
    out = {}
    if not isinstance(data, dict):
        return out
    for k, v in data.items():
        if k in ("errors", "error", "detail", "details", "message", "violations") and isinstance(v, (dict, list)):
            if isinstance(v, dict):
                out.update(complaints(v))
            for x in v if isinstance(v, list) else ():
                if isinstance(x, dict):
                    name = next((x[n] for n in ("field", "param", "path", "loc", "propertyPath", "property") if x.get(n)), None)
                    name = name[-1] if isinstance(name, list) else name
                    if isinstance(name, str):
                        out[name.split(".")[-1]] = str(x.get("message") or x.get("msg") or "required")
                elif isinstance(x, str) and (m := re.match(r"[\"'`]?(\w+)[\"'`]? (is|must|should|can)", x)):
                    out[m.group(1)] = x
        elif re.fullmatch(r"\w{1,40}", str(k)) and (isinstance(v, list) and v and isinstance(v[0], str)):
            out[k] = " ".join(map(str, v))
    return out


def better(name, said, had):
    """Another value for a field the program did not like."""
    said = said.lower()
    if "date" in said and "time" not in said:
        return "2026-02-01" if re.search(r"end|to$|until|due", name.lower()) else "2026-01-01"
    if "datetime" in said or "timestamp" in said or "iso" in said:
        return "2026-01-01T10:00:00Z"
    if re.search(r"integer|number|numeric|int\b|pk|primary|decimal", said):
        return 1
    if "bool" in said:
        return True
    if re.search(r"list|array", said):
        return []
    if re.search(r"dict|object|json", said):
        return {}
    if (one := re.search(r"(?:one of|expected|choices? (?:are|is))\W+(\w+)", said)):
        return one.group(1)
    if "string" in said or had is None:
        return guess(name)
    return None


class Maker:
    """What one account makes."""

    def __init__(self, scan, account, ways):
        self.scan, self.account, self.ways = scan, account, ways
        self.made, self.failed, self.busy = {}, set(), set()

    def one(self, name, use=None):
        """Make one record of NAME and what it hangs on -> {id, body, marks, needs}. USE: ids to use instead."""
        if use is None and (name in self.made or name in self.failed):
            return self.made.get(name)
        if name in self.busy or name not in self.ways:
            return None
        self.busy.add(name)
        try:
            got = self._make(name, use or {})
        finally:
            self.busy.discard(name)
        if use is None:
            if got:
                self.made[name] = got
            else:
                self.failed.add(name)
        return got

    def _make(self, name, use):
        r = self.ways[name][0]
        body, needs, mark, left_out = {}, {}, "rpr" + secrets.token_hex(5), set()

        def put(k, v):
            other = plain(k)
            if other in use:
                needs[k], body[k] = other, use[other]
                return
            if other != name and other in self.ways and not isinstance(v, (list, dict)):
                parent = self.one(other)
                if parent:
                    needs[k], body[k] = other, parent["id"]
                    return
            body[k] = mark if isinstance(v, str) and TEXT.search(k) and "mail" not in k.lower() else guess(k) if v == FILLED else v

        for k, v in (r.body or {}).items():
            put(k, v)
        for _ in range(5):
            a = clone(r, body).send(self.scan.client, self.account.get(self.scan.client))
            if a.ok:
                item = next((o for o in objects(a.json()) if any(o.get(i) for i in IDS)), None)
                if item is None:
                    return None
                return {"id": next(item[i] for i in IDS if item.get(i)), "mark": mark, "body": body, "needs": needs, "item": item}
            told = complaints(a.json()) if a.status in (400, 409, 422) else {}
            changed = False
            for k, said in list(told.items())[:20]:
                if k in ("non_field_errors",):
                    continue
                if k not in body and k not in left_out:
                    put(k, guess(k))
                    changed = True
                elif k in body and k not in needs:
                    new = better(k, said, body[k])
                    if new is None or new == body[k]:  # it may do without
                        body.pop(k)
                        left_out.add(k)
                    else:
                        body[k] = new
                    changed = True
            if not changed:
                return None
        return None


def listing(scan, show, account):
    q = {k: 100 if LIMIT.match(k) else v for k, v in show.query.items()}
    a = clone(show, show.body, q).send(scan.client, account.get(scan.client) if account else None)
    return a, [o for o in objects(a.json()) if any(o.get(i) for i in IDS)] if a.ok else []


def holds(records, made):
    """The record MADE is among RECORDS: the same number, and the same parent or the same text."""
    for o in records:
        if not any(str(o.get(i)) == str(made["id"]) for i in IDS):
            continue
        for k, v in made["body"].items():
            if (k in made["needs"] or v == made["mark"]) and (str(o.get(k)) == str(v) or isinstance(o.get(k), dict) and str(v) in map(str, o[k].values())):
                return o
    return None


def run(scan):
    users = scan.users()
    if len(users) < 2 or "write" in scan.deny:
        return
    ways = collections(scan)
    if not ways:
        return
    a, b = users[:2]
    until = time.time() + max(20, (scan.client.deadline - time.time()) * 0.12)
    his, hers = Maker(scan, a, ways), Maker(scan, b, ways)
    for name in ways:
        if time.time() > until:
            break
        his.one(name)
    if not his.made:
        return
    scan.surface.notes.append("서로 이어지는 자료를 한 계정으로 만들고 다른 계정으로 확인함: " + ", ".join(list(his.made)[:15]))
    private = set()  # what the program itself keeps from others
    seen = {}
    for name, made in his.made.items():
        show = ways[name][1]
        (mine, own), (other, records) = listing(scan, show, a), listing(scan, show, b)
        if not mine.ok or not holds(own, made):
            continue
        scan.mark("idor-read", scan.where(show))
        seen[name] = holds(records, made), other
        if seen[name][0] is None:
            private.add(name)
    for name, (record, other) in seen.items():
        made, (post, show) = his.made[name], ways[name]
        above = [p for p in made["needs"].values() if p in private]
        if record is not None and above:
            scan.found("idor-read", scan.where(show), f"{b.name}(으)로 로그인해 목록을 보자 {a.name}이(가) 만든 자료(번호 {made['id']})가 나왔습니다. "
                       f"이 자료가 속한 `{above[0]}`은(는) {b.name}에게 보이지 않으므로, 여기에서만 주인 확인이 빠졌습니다.",
                       show.show(session=b.session), hide(json.dumps(record, ensure_ascii=False)))
        for up in above[:1]:  # put something of our own on what we cannot even see
            if time.time() > until:
                return
            where = scan.where(post, ("body", next(k for k, p in made["needs"].items() if p == up)))
            new = hers.one(name, {p: his.made[p]["id"] for p in made["needs"].values() if p in his.made})
            scan.mark("idor-write", where)
            if new and holds(listing(scan, show, a)[1], new):
                scan.found("idor-write", where, f"{b.name}(으)로 로그인해 {a.name}의 `{up}`(번호 {his.made[up]['id']}) 안에 자료를 만들자 그대로 만들어졌고, "
                           f"{a.name}의 목록에 나타났습니다. {b.name}에게는 그 `{up}`이(가) 보이지 않습니다.",
                           clone(post, new["body"]).show(session=b.session), hide(json.dumps(new["item"], ensure_ascii=False)))
