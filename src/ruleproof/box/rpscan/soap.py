"""SOAP services describe themselves (WSDL): one request for every operation, with its fields as inputs."""

import re
from urllib.parse import urlsplit
from xml.etree import ElementTree

from .client import Req
from .surface import DANGER, guess

LIKELY = re.compile(r"soap|service|/ws[-_/]|\.asmx$|\.svc$|\.jws$", re.IGNORECASE)
COMMON = ("/service", "/services", "/soap", "/ws", "/webservice", "/webservices", "/api/soap", "/Service.asmx")


def local(tag):
    return tag.rpartition("}")[2]


def requests(path, text):
    """The operations in the WSDL TEXT, found at PATH."""
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return []
    if local(root.tag) != "definitions":
        return []
    space = root.get("targetNamespace", "")
    every = list(root.iter())
    named = {}  # schema name -> the names of the fields inside
    for e in every:
        if local(e.tag) in ("element", "complexType") and e.get("name"):
            inside = [x.get("name") for x in e.iter() if local(x.tag) == "element" and x.get("name") and x is not e]
            inside = inside or named.get(e.get("type", "").rpartition(":")[2], [])
            named.setdefault(e.get("name"), inside)
    messages = {}  # message -> fields; a part may be one field, or the name of an element that holds them
    for m in (e for e in every if local(e.tag) == "message"):
        fields = []
        for part in (x for x in m if local(x.tag) == "part"):
            element = part.get("element", "").rpartition(":")[2]
            fields += named.get(element, []) if element else [part.get("name", "")]
        messages[m.get("name")] = [f for f in fields if f]
    actions = {}
    for op in (e for b in every if local(b.tag) == "binding" for e in b if local(e.tag) == "operation"):
        actions[op.get("name")] = next((x.get("soapAction") for x in op if x.get("soapAction") is not None), "")
    ports = [urlsplit(e.get("location", "")).path for e in every if local(e.tag) == "address"]
    to = next((p for p in ports if p and p != "/"), path)
    out = []
    for op in (e for t in every if local(t.tag) == "portType" for e in t if local(e.tag) == "operation"):
        message = next((x.get("message", "").rpartition(":")[2] for x in op if local(x.tag) == "input"), "")
        name = op.get("name")
        if DANGER.search(name):
            continue
        wrap = ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope '
                'xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
                f'xmlns:rp="{space}"><soapenv:Body><rp:{name}>FIELDS</rp:{name}></soapenv:Body></soapenv:Envelope>')
        out.append(Req("POST", to, body={f: guess(f) for f in messages.get(message, [])}, kind="soap", source="openapi",
                       headers={"SOAPAction": f'"{actions.get(name, "")}"'}, field=name, wrap=wrap))
    return out


def find(client, surface, me):
    paths = {r.path for r in surface.reqs.values() if not r.path_params and "?" not in r.path
             and ("wsdl" in map(str.lower, r.query) or LIKELY.search(r.path))}
    n = 0
    for path in sorted({p.rstrip("/") for p in paths} | set(COMMON)):
        a = client.send("GET", f"{path}?wsdl", me)
        for r in requests(path, a.text) if a.ok and "definitions" in a.text[:3000] else ():
            surface.add(r)
            n += 1
    return n
