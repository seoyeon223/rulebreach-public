"""The scope file: what may be attacked, on whose authority, and how to start it.

Nothing runs unless this file names an owner, the basis of the permission and a local copy
of the target. A URL is never accepted as a target.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

METHODS = ("get", "post", "put", "patch")
SCAN_KEYS = {"setup": [], "requests": [], "start": [], "exclude": [], "max_requests": 150000, "minutes": 20, "pages": 25,
             "package_lookup": False}


class ScopeError(Exception):
    pass


@dataclass(frozen=True)
class Service:
    """A container the target needs next to it: a database, a stand-in for an outside service."""

    name: str  # its host name inside the sandbox
    image: str
    command: str = ""
    env: dict[str, str] = field(default_factory=dict)
    aliases: tuple[str, ...] = ()  # more host names, such as the real service's
    folder: Path | None = None  # mounted read-only at /service
    user: str = ""


@dataclass(frozen=True)
class Launch:
    command: str
    port: int
    base: str = "python:3.12-slim"
    requirements: str = ""  # path inside the source folder
    env: dict[str, str] = field(default_factory=dict)
    ready_timeout: int = 90
    ready_path: str = ""  # wait for this address too, when the page is up before what stands behind it
    image: str = ""  # a ready-made image instead of base + requirements
    entrypoint: str = ""  # a program of the image to start instead of its own, with command as its arguments
    build: tuple[str, ...] = ()  # commands that build the app inside the base image
    services: tuple[Service, ...] = ()
    switch_user: bool = False  # a ready-made image that starts as root and then drops to its own user
    front: str = ""  # "service:port" that stands before the target, such as a proxy
    folder: Path | None = None  # mounted read-only at /service, such as a script that starts the app


@dataclass(frozen=True)
class Scope:
    file: Path
    name: str
    source: Path | None  # None: only a ready-made image
    owner: str
    basis: str
    expires: date | None
    launch: Launch
    deny: frozenset[str]
    max_steps: int
    vars: dict[str, str]
    scenarios: Path
    accounts: tuple[dict, ...] = ()  # how to log in, for the automatic scan
    scan: dict = field(default_factory=dict)


def _need(data: dict, key: str, where: str):
    value = data.get(key)
    if value in (None, ""):
        raise ScopeError(f"{where}.{key} is missing")
    return value


def _section(data: dict, key: str) -> dict:
    value = data.get(key) or {}
    if not isinstance(value, dict):
        raise ScopeError(f"{key} must be a mapping")
    return value


def _request(step, where: str) -> None:
    path = next((step[m] for m in METHODS if m in step), None) if isinstance(step, dict) else None
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ScopeError(f"{where}: a request looks like {{post: /login, json: {{...}}}}")


def _accounts(data: dict) -> tuple[dict, ...]:
    raw = data.get("accounts") or []
    if not isinstance(raw, list):
        raise ScopeError("accounts must be a list")
    for n, a in enumerate(raw):
        where = f"accounts[{n}]"
        if not isinstance(a, dict):
            raise ScopeError(f"{where} must be a mapping")
        _need(a, "name", where)
        login = [] if a.get("headers") else [_need(a, "login", where)]
        for step in [*login, *(a.get("setup") or [])]:
            _request(step, where)
    return tuple(raw)


def _scan(data: dict) -> dict:
    raw = _section(data, "scan")
    if set(raw) - set(SCAN_KEYS):
        raise ScopeError(f"unknown under scan: {', '.join(sorted(set(raw) - set(SCAN_KEYS)))}")
    out = {**SCAN_KEYS, **raw}
    for step in out["setup"]:
        _request(step, "scan.setup")
    for step in out["requests"]:
        _request(step, "scan.requests")
    for path in [*out["start"], *out["exclude"]]:
        if not str(path).startswith("/") or str(path).startswith("//"):
            raise ScopeError(f"scan paths start with a single /: {path}")
    return out


def _mount(name, folder: Path, where: str) -> Path | None:
    if not name:
        return None
    mount = (folder / str(name)).resolve()
    if not mount.is_dir() or not mount.is_relative_to(folder):
        raise ScopeError(f"{where}.folder must be a folder next to the scope file")
    return mount


def _services(raw, folder: Path) -> tuple[Service, ...]:
    if not isinstance(raw, list):
        raise ScopeError("launch.services must be a list")
    out = []
    for n, s in enumerate(raw):
        where = f"launch.services[{n}]"
        if not isinstance(s, dict):
            raise ScopeError(f"{where} must be a mapping")
        name = str(_need(s, "name", where))
        if name in ("target", "collector", "llm") or name in [o.name for o in out]:
            raise ScopeError(f"{where}.name is taken: {name}")
        out.append(Service(name, str(_need(s, "image", where)), str(s.get("command") or ""),
                           {str(k): str(v) for k, v in _section(s, "env").items()},
                           tuple(str(a) for a in s.get("aliases") or []),
                           _mount(s.get("folder"), folder, where),
                           str(s.get("user") or "")))
    return tuple(out)


def load_scope(file: Path, source: Path | None = None, today: date | None = None) -> Scope:
    """Read FILE. SOURCE replaces target.source, to retest a fixed copy."""
    file = file.resolve()
    try:
        data = yaml.safe_load(file.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ScopeError(f"cannot read {file}: {exc}") from exc
    if not isinstance(data, dict):
        raise ScopeError(f"{file} is not a mapping")

    auth = _section(data, "authorization")
    owner = str(_need(auth, "owner", "authorization"))
    basis = str(_need(auth, "basis", "authorization"))
    expires = auth.get("expires")
    if expires is not None:
        if not isinstance(expires, date):
            raise ScopeError("authorization.expires must be a date (YYYY-MM-DD)")
        if (today or date.today()) > expires:
            raise ScopeError(f"the permission ended on {expires}")

    target, la = _section(data, "target"), _section(data, "launch")
    image = str(la.get("image") or "")
    raw = str(source or target.get("source") or "")
    path = None
    if raw or not image:
        raw = raw or str(_need(target, "source", "target"))
        if "://" in raw:
            raise ScopeError("target.source must be a local folder, not a URL")
        path = Path(raw).expanduser()
        path = (path if path.is_absolute() or source else file.parent / path).resolve()
        if not path.is_dir():
            raise ScopeError(f"target source folder not found: {path}")

    launch = Launch(
        command=str(la.get("command") or "") if image else str(_need(la, "command", "launch")),
        port=int(_need(la, "port", "launch")),
        base=str(la.get("base", Launch.base)),
        requirements=str(la.get("requirements") or ""),
        env={str(k): str(v) for k, v in _section(la, "env").items()},
        ready_timeout=int(la.get("ready_timeout", Launch.ready_timeout)),
        ready_path=str(la.get("ready_path") or ""),
        image=image,
        entrypoint=str(la.get("entrypoint") or ""),
        build=tuple(str(c) for c in la.get("build") or []),
        services=_services(la.get("services") or [], file.parent),
        front=str(la.get("front") or ""),
        switch_user=la.get("switch_user") is True,
        folder=_mount(la.get("folder"), file.parent, "launch"),
    )
    if launch.entrypoint and not image:
        raise ScopeError("launch.entrypoint needs launch.image")
    if launch.build and (image or launch.requirements):
        raise ScopeError("launch.build cannot be used with launch.image or launch.requirements")
    if launch.front and launch.front.partition(":")[0] not in [s.name for s in launch.services]:
        raise ScopeError("launch.front must be <service>:<port>, with a service from launch.services")
    if launch.requirements and path is None:
        raise ScopeError("launch.requirements needs target.source")
    if launch.requirements:
        req = (path / launch.requirements).resolve()
        if not req.is_relative_to(path) or not req.is_file():
            raise ScopeError(f"launch.requirements not found in the source: {launch.requirements}")
    return Scope(
        file=file,
        name=str(_need(target, "name", "target")),
        source=path,
        owner=owner,
        basis=basis,
        expires=expires,
        launch=launch,
        deny=frozenset(str(d) for d in data.get("deny") or []),
        max_steps=int(_section(data, "limits").get("max_steps", 500)),
        vars={str(k): str(v) for k, v in _section(data, "vars").items()},
        accounts=_accounts(data),
        scan=_scan(data),
        scenarios=(file.parent / str(data.get("scenarios", "scenarios"))).resolve(),
    )
