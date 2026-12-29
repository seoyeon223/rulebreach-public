"""GraphQL: one address, many operations. Ask for the schema and make a request of each one."""

import re

from .client import Req
from .surface import DANGER, guess

PATHS = ("/graphql", "/api/graphql", "/graphql/", "/v1/graphql", "/query", "/gql", "/graphiql")
REF = "kind name ofType { kind name ofType { kind name ofType { kind name } } }"
SCHEMA = ("{ __schema { queryType { name } mutationType { name } types { kind name "
          f"enumValues {{ name }} inputFields {{ name type {{ {REF} }} }} "
          f"fields {{ name type {{ {REF} }} args {{ name type {{ {REF} }} }} }} }} }} }}")


def _name(t):
    """String! or [String] -> how it is written in a query."""
    if t["kind"] == "NON_NULL":
        return _name(t["ofType"]) + "!"
    if t["kind"] == "LIST":
        return f"[{_name(t['ofType'])}]"
    return t["name"]


def _core(t):
    while t.get("ofType"):
        t = t["ofType"]
    return t


def _sample(types, name, t, depth=0):
    if t["kind"] == "NON_NULL":
        return _sample(types, name, t["ofType"], depth)
    if t["kind"] == "LIST":
        return [_sample(types, name, t["ofType"], depth)]
    info = types.get(t["name"], {})
    if t["kind"] == "ENUM":
        return ((info.get("enumValues") or [{}])[0]).get("name")
    if t["kind"] == "INPUT_OBJECT":
        return {} if depth > 2 else {f["name"]: _sample(types, f["name"], f["type"], depth + 1)
                                     for f in info.get("inputFields") or []}
    return {"Int": 1, "Float": 1, "Boolean": False, "ID": "1"}.get(t["name"], str(guess(name)))


def _select(types, t, depth=0):
    """The simple values of what comes back, and those one level below."""
    out = []
    for f in types.get(_core(t)["name"], {}).get("fields") or []:
        if any(a["type"]["kind"] == "NON_NULL" for a in f["args"]):
            continue
        core = _core(f["type"])
        if core["kind"] in ("SCALAR", "ENUM"):
            out.append(f["name"])
        elif depth < 1 and (inner := _select(types, f["type"], depth + 1)):
            out.append(f["name"] + inner)
    return " { " + " ".join(out) + " }" if out else ""


def operations(schema, path):
    types = {t["name"]: t for t in schema["types"]}
    for verb, root in (("query", schema.get("queryType")), ("mutation", schema.get("mutationType"))):
        for f in types.get((root or {}).get("name"), {}).get("fields") or []:
            if DANGER.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "-", f["name"])):
                continue
            chosen = _select(types, f["type"])
            if not chosen and _core(f["type"])["kind"] not in ("SCALAR", "ENUM"):
                continue
            head = ", ".join(f"${a['name']}: {_name(a['type'])}" for a in f["args"])
            use = ", ".join(f"{a['name']}: ${a['name']}" for a in f["args"])
            text = (f"{verb} rp{f'({head})' if head else ''} {{ {f['name']}{f'({use})' if use else ''}{chosen} }}")
            yield Req("POST", path, {}, {}, {a["name"]: _sample(types, a["name"], a["type"]) for a in f["args"]},
                      "json", "graphql", gql=text, field=f["name"])


def find(client, surface, session=None):
    seen = {r.path for r in surface.reqs.values() if re.search(r"graphi?ql|/gql", r.path, re.IGNORECASE)}
    for path in dict.fromkeys([*sorted(seen), *PATHS]):
        data = Req("POST", path, {}, {}, {}, "json", gql=SCHEMA).send(client, session).json()
        schema = ((data or {}).get("data") or {}).get("__schema") if isinstance(data, dict) else None
        if not isinstance(schema, dict):
            continue
        ops = list(operations(schema, path))
        for r in ops:
            surface.add(r)
        surface.notes.append(f"GraphQL 구조 {path}에서 요청 {len(ops)}개")
        return
