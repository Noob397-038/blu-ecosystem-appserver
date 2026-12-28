"""Sample .bluapp packages for the tests, signed with a THROWAWAY test key made on the spot (its private half is never
written anywhere).

    python3 -m tests.sample FOLDER    makes FOLDER/keys/test/<key id>.pub and FOLDER/packages/<a sample>.bluapp, for
                                      trying a running server (copy them into /srv/blu-apps, and take them out after)
"""

import hashlib
import io
import json
import struct
import sys
import tarfile
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from blu_appserver.package import key_id

APP_ID = "com.example.sample"


class TestKey:
    """An Ed25519 key that lives only in memory."""

    def __init__(self):
        self.private = Ed25519PrivateKey.generate()
        public = self.private.public_key()
        self.raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.ssh = public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        self.id = key_id(self.raw)

    def sign(self, data: bytes) -> bytes:
        return self.private.sign(data)

    def save_public(self, keys: Path, test: bool = True, name: str | None = None) -> Path:
        """Its public half, as a trusted key in a keys folder laid out as Blu AOS's (test keys in test/)."""
        folder = keys / "test" if test else keys
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / (name or f"{self.id}.pub")
        path.write_bytes(self.pem)
        return path


def png(width: int = 256, height: int = 256, pad: int = 0) -> bytes:
    """A grey PNG; `pad` adds an ancillary chunk of that many bytes (to make one too large)."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\x00" + bytes([0x55]) * width for _ in range(height))
    body = chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
    if pad:
        body += chunk(b"teXt", b"pad\x00" + b"x" * pad)
    return b"\x89PNG\r\n\x1a\n" + body + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def app_file(name, data: bytes | None = None, mode: int | None = None, kind=None, linkname: str = "") -> dict:
    """One member of app.tar: a file (data), a folder (data None), or another kind (kind: a tarfile type)."""
    return {"name": name, "data": data, "mode": mode, "kind": kind, "linkname": linkname}


DEFAULT_APP = (
    app_file("bin"),
    app_file("bin/sample", b"#!/usr/bin/python3\nprint('hello from the sample app')\n", 0o755),
    app_file("lib"),
    app_file("lib/README", b"Pure-Python libraries go here.\n", 0o644),
)


def app_tar(files=DEFAULT_APP) -> tuple[bytes, int]:
    """app.tar's bytes and its regular files' total size."""
    out, total = io.BytesIO(), 0
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for f in files:
            info = tarfile.TarInfo(f["name"])
            info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "root", "root"
            if f["kind"] is not None:
                info.type, info.linkname = f["kind"], f["linkname"]
                info.mode = f["mode"] if f["mode"] is not None else 0o644
                tar.addfile(info)
            elif f["data"] is None:
                info.type, info.mode = tarfile.DIRTYPE, f["mode"] if f["mode"] is not None else 0o755
                tar.addfile(info)
            else:
                info.size, info.mode = len(f["data"]), f["mode"] if f["mode"] is not None else 0o644
                tar.addfile(info, io.BytesIO(f["data"]))
                total += len(f["data"])
    return out.getvalue(), total


def manifest_bytes(fields: dict) -> bytes:
    """Written with sorted keys, as APP-PACKAGE.md says."""
    return (json.dumps(fields, sort_keys=True, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def base_manifest(key: TestKey, app_id: str, version: str, icon: bytes, app: bytes, installed: int,
                  test: bool = True) -> dict:
    return {
        "access": ["blu.work", "files.pick", "files.write:Documents", "notices"],
        "bluaos": {"generation": 1, "min_build": 29, "needs_blu": True, "min_blu": 6},
        "changes": {"en": "First version.", "bn": "প্রথম সংস্করণ।"},
        "entry": {"run": "bin/sample", "args": []},
        "files": [{"name": "icon.png", "sha256": hashlib.sha256(icon).hexdigest(), "size": len(icon)},
                  {"name": "app.tar", "sha256": hashlib.sha256(app).hexdigest(), "size": len(app)}],
        "format": 1,
        "id": app_id,
        "installed_size": installed,
        "kind": "app",
        "made": "2026-11-04T18:00:00+06:00",
        "name": {"en": "Sample", "bn": "নমুনা"},
        "publisher": {"id": "oceanblu", "name": "OceanBlu Technologies & Ventures Ltd."},
        "signer": key.id,
        "summary": {"en": "A sample app for testing the app server", "bn": "অ্যাপ সার্ভার পরীক্ষার নমুনা অ্যাপ"},
        "test": test,
        "version": version,
    }


DELETE = object()


def _merge(target: dict, changes: dict) -> None:
    for name, value in changes.items():
        if value is DELETE:
            target.pop(name, None)
        elif isinstance(value, dict) and isinstance(target.get(name), dict):
            _merge(target[name], value)
        else:
            target[name] = value


def build(folder: Path, key: TestKey, *, app_id: str = APP_ID, version: str = "1.0.0", file_name: str | None = None,
          changes: dict | None = None, app=DEFAULT_APP, icon: bytes | None = None, test: bool = True,
          members=None) -> Path:
    """A package in `folder`. `changes` are merged into the manifest before it is signed (DELETE removes a field);
    `members(list of (name, bytes)) -> list` may change the members after signing (to make a broken one)."""
    icon = png() if icon is None else icon
    app_bytes, installed = app_tar(app)
    fields = base_manifest(key, app_id, version, icon, app_bytes, installed, test)
    _merge(fields, changes or {})
    head = manifest_bytes(fields)
    parts = [("manifest.json", head), ("manifest.sig", key.sign(head)), ("icon.png", icon), ("app.tar", app_bytes)]
    if members is not None:
        parts = members(parts)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (file_name or f"{app_id}-{version}.bluapp")
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in parts:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    return path


def main(argv) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    folder = Path(argv[0])
    key = TestKey()
    print(key.save_public(folder / "keys"))
    print(build(folder / "packages", key, changes={"bluaos": {"min_build": 1, "min_blu": 1}}))
    print(f"key id {key.id} (the private half is gone: this key signs nothing else)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
