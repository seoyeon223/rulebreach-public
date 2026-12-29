"""Harmless proof objects, unique to one scenario run."""

from __future__ import annotations

import hashlib
import io
import os
import secrets
import struct
import tarfile
import zlib
from dataclasses import dataclass

SIZE = 8  # pixels per side


@dataclass(frozen=True)
class Canary:
    token: str
    pixels: bytes  # random RGB: if a download holds them, the server read our file

    @classmethod
    def new(cls) -> Canary:
        return cls(secrets.token_hex(8), os.urandom(SIZE * SIZE * 3))

    @property
    def image_path(self) -> str:
        return f"/srv/rp-{self.token}/canary.png"

    @property
    def text_path(self) -> str:
        return f"/srv/rp-{self.token}/canary.txt"

    @property
    def secret(self) -> str:
        """What the text file holds. Never sent in a request, so an echo cannot show it."""
        return "canary-" + hashlib.sha256(self.token.encode()).hexdigest()[:24]

    def values(self, collector: str) -> dict[str, str]:
        """What a scenario may name as {{...}}."""
        return {"canary.image": self.image_path, "canary.file": self.text_path, "canary.secret": self.secret,
                "canary.token": self.token, "collector.url": collector}

    def png(self) -> bytes:
        def chunk(kind: bytes, data: bytes) -> bytes:
            return (struct.pack(">I", len(data)) + kind + data
                    + struct.pack(">I", zlib.crc32(kind + data)))
        row = SIZE * 3
        raw = b"".join(b"\0" + self.pixels[i:i + row] for i in range(0, len(self.pixels), row))
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))

    def tar(self) -> bytes:
        """An archive to unpack at / in the target: a readable image and text file outside the app folder."""
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as t:
            folder = tarfile.TarInfo(f"srv/rp-{self.token}")
            folder.type, folder.mode = tarfile.DIRTYPE, 0o755
            t.addfile(folder)
            for path, data in ((self.image_path, self.png()), (self.text_path, self.secret.encode())):
                info = tarfile.TarInfo(path.lstrip("/"))
                info.size, info.mode = len(data), 0o644
                t.addfile(info, io.BytesIO(data))
        return out.getvalue()

    def image_in(self, blob: bytes) -> bool:
        """True if BLOB (a PDF or any file) carries the canary's pixels."""
        if self.pixels in blob or self.png() in blob:
            return True
        if not blob.startswith(b"%PDF"):
            return False
        from pypdf import PdfReader
        from pypdf.errors import PyPdfError

        try:
            for obj in _image_streams(PdfReader(io.BytesIO(blob))):
                if self.pixels in obj:
                    return True
        except PyPdfError:
            return False
        return False


def _image_streams(reader):
    for page in reader.pages:
        resources = page.get("/Resources")
        xobjects = resources.get_object().get("/XObject") if resources else None
        for ref in (xobjects.get_object().values() if xobjects else ()):
            obj = ref.get_object()
            if obj.get("/Subtype") == "/Image":
                yield obj.get_data()
