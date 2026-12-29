"""Take the program's own code out of a container image, to read it. Nothing in it is run.

Only text files that may name addresses are kept. Libraries and the operating system are left out.
From compiled programs (Go, Java) only the addresses written in them are kept, as a small text file.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
import tarfile
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from .hints import CODE, SKIP

SYSTEM = re.compile(
    r"(proc|sys|dev|run|boot|media|mnt|lib\w*|sbin|bin|etc(?!/(nginx|apache2))|usr/(lib\w*|include|games|sbin)|"
    r"usr/share(?!/(nginx|webapps|\w*[-_]?(html|www|app)))|"
    r"usr/local/(go|include|share|lib/(?!node_modules|python))|var/(cache|log|spool|lib/(dpkg|apt|apk)))(/|$)")
LIBRARY = {*SKIP, "bower_components", "site-packages", "dist-packages", "third_party", "locale", "locales", "i18n",
           "migrations", "fixtures", "docs", "examples", "corepack", "npm", "yarn", "pnpm", ".pnpm", ".yarn", ".cache"} - {"dist", "build", "target"}
TEXT = {*CODE, ".csv", ".yml", ".yaml", ".json", ".phtml", ".inc", ".tag"}
DATA = re.compile(r"(openapi|swagger|routes?|routing|api-?docs?)[\w.-]*\.(json|ya?ml)$", re.IGNORECASE)
MAX_FILE, MAX_ALL, MAX_BINARY = 1_000_000, 120_000_000, 250_000_000
WRITTEN = re.compile(rb"/[A-Za-z][\w{}:*.$-]{0,40}(?:/[\w{}:*.$-]{1,40}){0,7}")
WEB_CLASS = re.compile(rb"web/bind/annotation|ws/rs/(Path|GET|POST)|HttpServlet|javalin|io/micronaut/http|vertx/ext/web")


def own_names(image: str, config: dict) -> set[str]:
    """What the program is called: a package of that name is the program itself and not a library."""
    words = [image.split("@")[0].rsplit(":", 1)[0].split("/")[-1], image.split("/")[-2] if "/" in image else ""]
    command = " ".join([*(config.get("Entrypoint") or []), *(config.get("Cmd") or [])])
    words += re.findall(r"[\w-]{3,}", command)
    plain = {w.lower().replace("-", "_") for w in words if w}
    return plain - {"python", "python3", "node", "npm", "bash", "sh", "start", "server", "run", "app", "main", "serve", "web",
                    "uvicorn", "gunicorn", "flask", "django", "tini", "exec", "library", "entrypoint", "docker"}


def wanted(path: str, names: set[str]) -> bool:
    if SYSTEM.match(path):
        return False
    parts = PurePosixPath(path).parts[:-1]
    for n, p in enumerate(parts):
        if p not in LIBRARY:
            continue
        inside = parts[n + 1].lower().replace("-", "_") if len(parts) > n + 1 else ""
        if p in ("site-packages", "dist-packages", "node_modules") and inside in names:
            continue
        return False
    return True


def go_routes(data: bytes) -> list[str]:
    """Go keeps its texts side by side with nothing in between, so one match may be several addresses."""
    out = {}
    for m in WRITTEN.finditer(data):
        text = m.group(0).decode()
        first = re.match(r"/(api|rest|v\d+)(?=/)", text)
        for piece in re.split(rf"(?={re.escape(first.group(0))}/)", text) if first else [text]:
            if piece and re.fullmatch(r"(/(\{?[:*]?[A-Za-z][\w-]*\}?|v\d+))+(/\*)?/?", piece) and len(piece) > 3:
                out[piece] = 1
    # without a common start they are file names and types far more often than addresses
    return [p for p in out if re.match(r"/(api|rest|v\d)(/|$)", p) or re.search(r"[:{]\w+", p)][:1500]


def constants(data: bytes) -> tuple[list[str], list[str]]:
    """(every text in a compiled Java class, those the program itself uses as a text)"""
    if data[:4] != b"\xca\xfe\xba\xbe":
        return [], []
    texts, used, at, n, count = {}, [], 10, 1, int.from_bytes(data[8:10], "big")
    sizes = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
    while n < count and at < len(data):
        tag = data[at]
        if tag == 1:
            size = int.from_bytes(data[at + 1:at + 3], "big")
            texts[n] = data[at + 3:at + 3 + size].decode("utf-8", "replace")
            at += 3 + size
        elif tag in sizes:
            if tag == 8:
                used.append(int.from_bytes(data[at + 1:at + 3], "big"))
            at += 1 + sizes[tag]
        else:
            break
        n += 2 if tag in (5, 6) else 1
    return list(texts.values()), [texts[i] for i in used if i in texts]


class Java:
    """The addresses of a compiled Java program: [method, address, names of its values]"""

    def __init__(self, names: set[str]) -> None:
        self.names, self.paths, self.servlets, self.maps = names, {}, {}, []

    def take(self, name: str, data: bytes) -> None:
        if not WEB_CLASS.search(data):
            return
        every, used = constants(data)
        values = [t for t in used if re.fullmatch(r"[a-z]\w{0,24}", t)][:12] if b"getParameter" in data else []
        self.servlets[re.sub(r"^.*?classes/|\.class$", "", name).replace("/", ".")] = values
        if b"HttpServlet;" in data and b"annotation" not in data:
            return  # web.xml says where it is
        # the first address in a class often stands before the others
        paths = [t for t in every if re.fullmatch(r"(/[\w{}:.*-]+)+/?", t)]
        first = next((p for p in paths if "{" not in p), None)
        for p in paths + ([first.rstrip("/") + p for p in paths if p != first] if first else []):
            self.paths.setdefault(p, [])

    def web_xml(self, text: str) -> None:
        kinds = dict(re.findall(r"<servlet-name>\s*([^<]+?)\s*</servlet-name>\s*<servlet-class>\s*([^<]+?)\s*</servlet-class>", text))
        for body in re.findall(r"<servlet-mapping>(.*?)</servlet-mapping>", text, re.DOTALL):
            name = re.search(r"<servlet-name>\s*([^<]+?)\s*<", body)
            for url in re.findall(r"<url-pattern>\s*([^<]+?)\s*<", body):
                self.maps.append((url, kinds.get(name.group(1), "") if name else ""))

    def archive(self, data: bytes) -> None:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for i in z.infolist():
                    low = i.filename.lower()
                    if low.endswith(".class") and i.file_size < MAX_FILE:
                        self.take(i.filename, z.read(i))
                    elif low.endswith("web-inf/web.xml") and i.file_size < MAX_FILE:
                        self.web_xml(z.read(i).decode("utf-8", "replace"))
                    elif low.endswith((".jar", ".war")) and i.file_size < MAX_BINARY and any(
                            w in low.rsplit("/", 1)[-1].replace("-", "_") for w in self.names if len(w) > 3):
                        self.archive(z.read(i))
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError):
            pass

    def routes(self) -> list[list]:
        out = [["GET", p, v] for p, v in self.paths.items()]
        for url, kind in self.maps:
            for method in ("GET", "POST"):
                out.append([method, url, self.servlets.get(kind, [])])
        return out[:1500]


def unpack(stream, to: Path, names: set[str]) -> int:
    """Read the file system of an image from STREAM and write the program's own code under TO."""
    total = kept = 0
    found: dict[str, int] = {}
    java = Java(names)
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for m in tar:
            path = str(PurePosixPath(m.name.removeprefix("./").lstrip("/")))
            if not m.isreg() or ".." in PurePosixPath(path).parts or "\x00" in path:
                continue
            suffix, base = PurePosixPath(path).suffix.lower(), PurePosixPath(path).name
            text = suffix in TEXT and m.size < MAX_FILE and total < MAX_ALL
            if text and suffix in (".json", ".yml", ".yaml") and not DATA.search(base):
                text = False
            if text and wanted(path, names):
                target = to / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(tar.extractfile(m).read())
                total, kept = total + m.size, kept + 1
            elif suffix in (".jar", ".war") and m.size < MAX_BINARY and not path.startswith(("usr/lib", "opt/java")):
                if suffix == ".war" or any(w in base.lower().replace("-", "_") for w in {*names, "app"}):
                    java.archive(tar.extractfile(m).read())
            elif suffix == ".class" and m.size < MAX_FILE and not path.startswith("usr/lib"):
                java.take(path, tar.extractfile(m).read())
            elif path.endswith("WEB-INF/web.xml") and m.size < MAX_FILE:
                java.web_xml(tar.extractfile(m).read().decode("utf-8", "replace"))
            elif m.mode & 0o111 and 3_000_000 < m.size < MAX_BINARY and suffix in ("", ".bin") and (
                    not SYSTEM.match(path) or base.lower().replace("-", "_") in names):
                data = tar.extractfile(m).read()
                if data[:4] == b"\x7fELF" and b"Go build" in data[:2_000_000] + data[-2_000_000:] or b"\xff Go buildinf:" in data:
                    found.update(dict.fromkeys(go_routes(data)))
    compiled = [["GET", p, []] for p in found] + java.routes()
    if compiled:
        (to / "ruleproof-compiled.routes").write_text(json.dumps(compiled), encoding="utf-8")
    return kept


def extract(image: str, to: Path, log: Callable[[str], None] = lambda s: None) -> Path | None:
    """The code in IMAGE, under TO; None when it cannot be read."""
    ask = lambda *a: subprocess.run(["docker", *a], capture_output=True, text=True, encoding="utf-8", timeout=120, check=True)
    box = None
    try:
        config = json.loads(ask("image", "inspect", image).stdout)[0].get("Config") or {}
        box = ask("create", "--network", "none", image, *([] if config.get("Cmd") or config.get("Entrypoint") else ["none"])).stdout.strip()
        with subprocess.Popen(["docker", "export", box], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
            n = unpack(p.stdout, to, own_names(image, config))
            p.stdout.read()
        log(f"  이미지 안에서 앱의 코드 파일 {n}개를 읽음")
        return to
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as exc:
        log(f"  이미지 안의 코드를 읽지 못함: {type(exc).__name__}")
        return None
    finally:
        if box:
            subprocess.run(["docker", "rm", "-f", box], capture_output=True, check=False)
