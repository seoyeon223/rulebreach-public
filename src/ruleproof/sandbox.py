"""Docker sandbox: the target and the attacker's browser on a network with no way out.

Adapted from sinkscope's prove/sandbox.py and agentscope's sandbox.py. The network is
created with --internal and checked before anything starts. The browser runs inside it, so
no port is published on the host and this works the same on Linux, macOS and Windows.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Self

from .canary import Canary
from .scope import Scope

BOX = Path(__file__).parent / "box"
PLAYWRIGHT = "1.56.0"
ATTACKER_BASE = f"mcr.microsoft.com/playwright/python:v{PLAYWRIGHT}-noble"
COLLECTOR_URL = "http://collector:8080"
MARK = "__RULEPROOF__"
RESTART = "__RULEPROOF_RESTART__"
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
CA_VARS = ("PIP_CERT", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE")
NOT_COPIED = (".git", "node_modules", ".venv", "venv", "__pycache__", ".env")
HARDENING = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534"]

# strace and its libraries, copied to /rp so that they run in any target image, whatever it has
HOOK = base64.b64encode((BOX / "sqlite_watch.c").read_bytes()).decode()
WATCHER = ("RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends strace gcc libc6-dev && mkdir -p /rp/lib"
           f" && echo {HOOK} | base64 -d > /tmp/hook.c && gcc -shared -nostdlib -fPIC -O2 -fno-stack-protector -fno-builtin"
           " -Wl,-z,noexecstack -o /rp/sqlite.so /tmp/hook.c && apt-get purge -y -qq --auto-remove gcc libc6-dev"
           " && cp $(which strace) /rp/ && ldd /rp/strace | awk '/=> \\//{print $3}' | xargs -I@ cp -L @ /rp/lib/"
           " && cp -L $(ldd /rp/strace | awk '/ld-linux/{print $1}') /rp/ld && chown -R 65534:65534 /rp\n")
STORES = re.compile(r"mysql|maria|postgres|mongo|redis|database|memcached|rabbitmq|elasticsearch|mailhog", re.IGNORECASE)

# what Apache, MySQL and the like need to open their files and change to their own user
SWITCH = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID", "NET_BIND_SERVICE"]


class SandboxError(Exception):
    pass


def _docker(*args: str, check: bool = True, **kw) -> subprocess.CompletedProcess:
    kw.setdefault("timeout", 120)
    if not isinstance(kw.get("input"), bytes):
        kw.setdefault("text", True)
        kw.setdefault("encoding", "utf-8")
    try:
        return subprocess.run(["docker", *args], capture_output=True, check=check, **kw)
    except FileNotFoundError as exc:
        raise SandboxError("docker is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise SandboxError(f"docker {args[0]} timed out") from exc
    except subprocess.CalledProcessError as exc:
        err = exc.stderr if isinstance(exc.stderr, str) else exc.stderr.decode("utf-8", "replace")
        raise SandboxError(f"docker {args[0]} failed: {err.strip()[-600:]}") from exc


def docker_available() -> bool:
    try:
        return _docker("info", check=False, timeout=20).returncode == 0
    except SandboxError:
        return False


def _exists(image: str) -> bool:
    return _docker("image", "inspect", image, check=False).returncode == 0


def _build(tag: str, ctx: Path, dockerfile: Callable[[bool], str]) -> str:
    """Build CTX. Only this step uses the internet. DOCKERFILE is told if there is a ca.crt."""
    ca = next((os.environ[v] for v in CA_VARS
               if os.environ.get(v) and Path(os.environ[v]).is_file()), None)
    if ca:
        shutil.copy(ca, ctx / "ca.crt")
    (ctx / "Dockerfile").write_text(dockerfile(bool(ca)), encoding="utf-8")
    args = ["build", "-q", "-t", tag]
    proxies = [v for v in PROXY_VARS if os.environ.get(v)]
    if proxies:
        args.append("--network=host")
        for v in proxies:
            args += ["--build-arg", f"{v}={os.environ[v]}"]
    _docker(*args, str(ctx), timeout=1800)
    return tag


def build_image(base: str, requirements: str, more: str = "") -> str:
    """Build (or reuse) an image with pip packages, and what the Dockerfile lines in MORE add."""
    tag = "ruleproof:" + hashlib.sha256(f"{base}\n{requirements}{more}".encode()).hexdigest()[:12]
    if _exists(tag):
        return tag
    with tempfile.TemporaryDirectory(prefix="ruleproof-build-") as ctx:
        (Path(ctx) / "requirements.txt").write_text(requirements, encoding="utf-8")
        return _build(tag, Path(ctx), lambda ca: (
            f"FROM {base}\nCOPY . /tmp/build/\n"
            f"RUN {'PIP_CERT=/tmp/build/ca.crt ' if ca else ''}pip install --no-cache-dir "
            "--break-system-packages -r /tmp/build/requirements.txt && rm -rf /tmp/build\n" + more))


def build_source(base: str, commands: tuple[str, ...], source: Path) -> str:
    """Build (or reuse) an image with a copy of the source in /app, built as an ordinary user."""
    with tempfile.TemporaryDirectory(prefix="ruleproof-build-") as ctx:
        app = Path(ctx) / "app"
        shutil.copytree(source, app, symlinks=True, ignore=shutil.ignore_patterns(*NOT_COPIED))
        seen = hashlib.sha256("\n".join([base, *commands]).encode())
        for f in sorted(app.rglob("*")):
            if f.is_file() and not f.is_symlink():
                seen.update(f"\n{f.relative_to(app)}\n".encode() + f.read_bytes())
        tag = "ruleproof-app:" + seen.hexdigest()[:12]
        if _exists(tag):
            return tag

        def dockerfile(ca: bool) -> str:
            trust = "export NODE_EXTRA_CA_CERTS=/tmp/ca.crt PIP_CERT=/tmp/ca.crt; " if ca else ""
            return (f"FROM {base}\n" + ("COPY ca.crt /tmp/ca.crt\n" if ca else "")
                    + "RUN mkdir /app && chown 65534:65534 /app\nWORKDIR /app\nUSER 65534:65534\n"
                    "ENV HOME=/tmp\nCOPY --chown=65534:65534 app/ /app/\n"
                    + "".join(f"RUN {trust}{c}\n" for c in commands))

        return _build(tag, Path(ctx), dockerfile)


def prepare(scope: Scope) -> tuple[str, str]:
    """(target image, attacker image)"""
    try:
        attacker = build_image(ATTACKER_BASE, f"playwright=={PLAYWRIGHT}\n", WATCHER)
    except SandboxError:  # no package server: scan from the outside only
        attacker = build_image(ATTACKER_BASE, f"playwright=={PLAYWRIGHT}\n")
    for image in (scope.launch.image, *(s.image for s in scope.launch.services)):
        if image and not _exists(image):
            _docker("pull", "-q", image, timeout=1800)
    if scope.launch.image:
        return scope.launch.image, attacker
    if scope.launch.build:
        return build_source(scope.launch.base, scope.launch.build, scope.source), attacker
    reqs = ""
    if scope.launch.requirements:
        raw = (scope.source / scope.launch.requirements).read_bytes()
        reqs = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    return build_image(scope.launch.base, reqs), attacker


class Sandbox:
    """One fresh target and one attacker. Use as a context manager, once per scenario."""

    def __init__(self, scope: Scope, images: tuple[str, str], canary: Canary, watch: bool = False) -> None:
        """WATCH: let the scan see what an input becomes inside the target."""
        self.scope, self.canary, self.watch = scope, canary, watch
        self.target_image, self.attacker_image = images
        uid = uuid.uuid4().hex[:10]
        self.network = f"ruleproof-{uid}"
        self.volume = f"ruleproof-watch-{uid}"
        self.target = f"ruleproof-target-{uid}"
        self.attacker = f"ruleproof-attacker-{uid}"
        self.services = {s.name: f"ruleproof-{s.name}-{uid}" for s in scope.launch.services}
        # browsers leave out port 80, and we compare their addresses with ours
        self.direct = f"http://target:{scope.launch.port}".removesuffix(":80")
        self.base = (f"http://{scope.launch.front}".removesuffix(":80") if scope.launch.front
                     else self.direct)

    def __enter__(self) -> Self:
        try:
            try:
                self._start()
            except SandboxError:
                if not self.watch:
                    raise
                self.close()  # some programs do not start with the hook for SQLite
                self.watch = False
                self._start()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _start(self) -> None:
        _docker("network", "create", "--internal", self.network)
        info = json.loads(_docker("network", "inspect", self.network).stdout)[0]
        if not info.get("Internal"):
            raise SandboxError("the sandbox network is not internal; refusing to start")
        # --init clears away finished browser processes, which would otherwise use up the process limit
        _docker("run", "-d", "--init", "--name", self.attacker, "--network", self.network,
                "--network-alias", "collector", "--network-alias", "llm", *HARDENING, "--pids-limit", "512",
                "--memory", "2g", "--shm-size", "512m", "-e", "HOME=/tmp",
                *(["-v", f"{self.volume}:/rp"] if self.watch else []),
                "-v", f"{BOX}:/box:ro", self.attacker_image, "python3", "-u", "/box/collector.py",
                *([f"/rp/{n}" for n in self._watched()] if self.watch else []))
        la = self.scope.launch
        for s in la.services:
            args = [x for a in (s.name, *s.aliases) for x in ("--network-alias", a)]
            args += [x for k, v in s.env.items() for x in ("-e", f"{k}={v}")]
            args += ["-v", f"{s.folder}:/service:ro"] if s.folder else []
            args += ["-v", f"{self.scope.source}:/src:ro"] if s.folder and self.scope.source else []
            args += ["--user", s.user] if s.user else []
            _docker("run", "-d", "--name", self.services[s.name], "--network", self.network,
                    # one that needs another service may stop until that one is ready
                    "--restart", "on-failure:20",
                    *HARDENING[:4], "--pids-limit", "256", "--memory", "768m", *args,
                    *self._hook(s.name), s.image, *shlex.split(s.command))
        env = [x for k, v in la.env.items() for x in ("-e", f"{k}={v}")]
        entry = la.entrypoint  # empty: the image's own
        if la.build:
            how, entry, command = list(HARDENING), "sh", ["-c", la.command]
        elif self.scope.source and not la.image:
            # Mounted read-only and copied, so an attack never changes your copy.
            how = [*HARDENING, "--tmpfs", "/work:mode=1777,exec", "-e", "HOME=/tmp",
                   "-v", f"{self.scope.source}:/src:ro"]
            entry, command = "sh", ["-c", f"cp -r /src/. /work/ && cd /work && exec {la.command}"]
        else:
            how = HARDENING[:4]  # the image decides its user
            how += [x for c in SWITCH for x in ("--cap-add", c)] if la.switch_user else []
            command = shlex.split(la.command)
        how += ["-v", f"{la.folder}:/service:ro"] if la.folder else []
        _docker("run", "-d", "--name", self.target, "--network", self.network,
                "--network-alias", "target", "--pids-limit", "256", "--memory", "1g", *how, *env,
                *self._hook("target"), *(["--entrypoint", entry] if entry else []), self.target_image, *command)
        _docker("cp", "-", f"{self.target}:/", input=self.canary.tar())
        waits = [(b, b != self.direct) for b in dict.fromkeys((self.direct, self.base))]
        waits += [(self.base + la.ready_path, True)] if la.ready_path else []
        for base, behind in waits:
            job = {"base": base, "ready": la.ready_timeout, "behind": behind}
            if not self._drive(job, la.ready_timeout + 30)["ready"]:
                who = self.target if not la.front or base == self.direct else self.services[la.front.partition(":")[0]]
                logs = _docker("logs", "--tail", "15", who, check=False)
                raise SandboxError("the target did not start:\n"
                                   + (logs.stdout + logs.stderr)[-1500:])
        self._attach()

    def _watched(self) -> list[str]:
        """The containers that run the app's own code. A database is watched from its clients."""
        return ["target", *(s.name for s in self.scope.launch.services if not STORES.search(f"{s.name} {s.image}"))]

    def _hook(self, name: str) -> list[str]:
        """What NAME starts with, so that SQL given to SQLite, which stays inside the program, can be seen as well."""
        if not self.watch or name not in self._watched():
            return []
        return ["-v", f"{self.volume}:/rp:ro", "-e", "LD_PRELOAD=/rp/sqlite.so"]

    def _attach(self) -> None:
        """Beside every watched container, one that sees its processes. It has no network. The second
        capability is for reading which connection a number stands for, in programs of other users."""
        for name in self._watched() if self.watch else []:
            of = self.target if name == "target" else self.services[name]
            _docker("run", "-d", "--name", f"{of}-watch", "--pid", f"container:{of}", "--network", "none",
                    *HARDENING[:4], "--cap-add", "SYS_PTRACE", "--cap-add", "DAC_READ_SEARCH", "--memory", "256m", "-v", f"{self.volume}:/rp",
                    "-v", f"{BOX}:/box:ro", self.attacker_image, "python3", "-u", "/box/watcher.py", f"/rp/{name}")

    def close(self) -> None:
        for name in self._watched():
            _docker("rm", "-f", f"{self.target if name == 'target' else self.services[name]}-watch", check=False)
        for c in (self.target, self.attacker, *self.services.values()):
            _docker("rm", "-f", "-v", c, check=False)
        _docker("network", "rm", self.network, check=False)
        if self.watch:
            _docker("volume", "rm", self.volume, check=False)

    def _drive(self, job: dict, timeout: int) -> dict:
        p = _docker("exec", "-i", self.attacker, "python3", "/box/driver.py", check=False,
                    input=json.dumps({"base": self.base, **job}), timeout=timeout)
        for line in reversed(p.stdout.splitlines()):
            if line.startswith(MARK):
                return json.loads(line[len(MARK):])
        raise SandboxError(f"the browser driver failed: {p.stderr.strip()[-600:]}")

    def play(self, steps: list[dict], probes: list[str], step_timeout: int = 20) -> dict:
        """Play STEPS in a fresh browser session. Adds the target's requests to the collector."""
        before = len(self._hits())
        seen = self._drive({"steps": steps, "probes": probes, "timeout": step_timeout,
                            "accounts": list(self.scope.accounts)},
                           60 + step_timeout * (len(steps) + 1))
        seen["collector"] = self._hits()[before:]
        return seen

    def scan(self, job: dict, timeout: int, log: Callable[[str], None]) -> dict:
        """Run the automatic scan (box/scan.py) and pass its progress on."""
        p = subprocess.Popen(["docker", "exec", "-i", self.attacker, "python3", "-u", "/box/scan.py"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace")
        timer = threading.Timer(timeout, p.kill)
        timer.start()
        tail = []
        try:
            p.stdin.write(json.dumps({"base": self.base, **job}))
            p.stdin.close()
            for line in p.stdout:
                if line.startswith(RESTART):
                    _docker("restart", "-t", "1", self.target, check=False)
                    if self.watch:  # its processes are new ones
                        _docker("restart", "-t", "1", f"{self.target}-watch", check=False)
                    continue
                if line.startswith(MARK):
                    return json.loads(line[len(MARK):])
                log(line.rstrip())
                tail = [*tail[-15:], line]
        finally:
            timer.cancel()
            p.kill()
            p.wait()
        raise SandboxError("the automatic scan stopped early:\n" + "".join(tail)[-1500:])

    def _hits(self) -> list[str]:
        out = _docker("logs", self.attacker, check=False).stdout
        return [ln[4:] for ln in out.splitlines() if ln.startswith("HIT ")]
