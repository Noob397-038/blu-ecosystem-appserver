"""One .bluapp file, checked the way APP-PACKAGE.md (contract 1.0) says, before the server ever lists it.

    <id>-<version>.bluapp   an uncompressed tar (POSIX/PAX), exactly these members, in this order:
      manifest.json         at most 64 KiB; its exact bytes are what is signed
      manifest.sig          the Ed25519 signature of those bytes, 64 raw bytes, made with an app key
      icon.png              a 256 x 256 PNG, at most 256 KiB
      app.tar               the app's own files: an uncompressed tar of regular files and folders only

The checks run in the order Blu AOS's installer runs them (APP-PACKAGE.md, "How Blu AOS installs an app"), and a
package that fails one is `Refused` with that step's code (`bad-package`, `signature-invalid`, `untrusted-signer`,
`wrong-package`, `access-unknown`, `unsafe-files`). Two codes are this server's own, for what the contract states but
names no code for: `test-mismatch` (a test key's package that does not say `"test": true`, or the other way round).

Nothing is extracted to disk: the tar is read member by member, by offset, and the whole file is read once, from
the start, for its own SHA-256 and its members'.
"""

import base64
import hashlib
import json
import re
import tarfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

KIB, MIB, GIB = 1 << 10, 1 << 20, 1 << 30
FILE_MOST = 1 * GIB
MANIFEST_MOST = 64 * KIB
SIGNATURE_SIZE = 64
ICON_MOST = 256 * KIB
ICON_SIDE = 256
MEMBERS = ("manifest.json", "manifest.sig", "icon.png", "app.tar")
FILES = ("icon.png", "app.tar")
CHUNK = 4 * MIB
PATH_MOST = 255

ID = re.compile(r"[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*){2,}")
ID_MOST = 64
VERSION = re.compile(r"(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})")
PUBLISHER_ID = re.compile(r"[a-z][a-z0-9-]{1,31}")
HEX64 = re.compile(r"[0-9a-f]{64}")
KEY_ID = re.compile(r"[0-9a-f]{16}")
TEXT_MOST = {"name": 40, "summary": 120, "changes": 2000}
PLACES = ("Documents", "Downloads", "Pictures", "Music", "Videos", "Desktop")
ACCESS = frozenset(["files.pick", "network", "sound", "microphone", "camera", "notices", "blu.work", "cursor"]
                   + [f"files.{how}:{place}" for how in ("read", "write") for place in PLACES])
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class Refused(Exception):
    """A package that is not listed. `code` is the contract's refusal code; `detail` says what exactly."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def version_tuple(text: str) -> tuple[int, int, int]:
    """An app version, MAJOR.MINOR.PATCH, as numbers to compare part by part from the left."""
    if not isinstance(text, str) or not VERSION.fullmatch(text):
        raise ValueError(f"not an app version: {text!r}")
    return tuple(int(part) for part in text.split("."))


def valid_id(text) -> bool:
    return isinstance(text, str) and len(text) <= ID_MOST and ID.fullmatch(text) is not None


def valid_version(text) -> bool:
    return isinstance(text, str) and VERSION.fullmatch(text) is not None


# --- app keys --------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Key:
    """A trusted app public key. Its id is the first 16 hex characters of the SHA-256 of its 32 raw bytes."""
    id: str
    raw: bytes
    test: bool
    source: str


def key_id(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:16]


def parse_public_key(data: bytes) -> bytes:
    """The 32 raw bytes of an Ed25519 public key given as PEM (as Blu AOS keeps its keys), as an OpenSSH
    `ssh-ed25519` line, or as the base64 of the 32 bytes. ValueError for anything else."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    text = data.strip()
    if text.startswith(b"-----BEGIN"):
        key = serialization.load_pem_public_key(text)
    elif text.startswith(b"ssh-ed25519 "):
        key = serialization.load_ssh_public_key(text)
    else:
        try:
            raw = base64.b64decode(text, validate=True)
        except ValueError:
            raise ValueError("not PEM, OpenSSH or base64") from None
        if len(raw) != 32:
            raise ValueError("base64, but not 32 bytes")
        return raw
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("not an Ed25519 key")
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def load_keys(folder: Path) -> tuple[dict[str, Key], list[str]]:
    """The trusted app keys, by key id, laid out as Blu AOS lays out its own (bluaos/data/app-keys/, read the same way
    by `bluaos.appkg --keys DIR`): release keys are `folder/*.pub`, TEST keys `folder/test/*.pub`. Also a line for each
    file that is not a usable key, or looks misplaced."""
    keys: dict[str, Key] = {}
    problems: list[str] = []
    if not folder.is_dir():
        return keys, [f"{folder}: no keys folder"]
    for test, where in ((True, folder / "test"), (False, folder)):     # a key in both is a test key, as for appkg
        for path in sorted(where.glob("*.pub")) if where.is_dir() else []:
            shown = f"test/{path.name}" if test else path.name
            try:
                raw = parse_public_key(path.read_bytes())
            except (OSError, ValueError) as error:
                problems.append(f"{shown}: not an Ed25519 public key ({error})")
                continue
            key = Key(key_id(raw), raw, test, shown)
            if key.id in keys:
                problems.append(f"{shown}: the same key as {keys[key.id].source}; {keys[key.id].source} is used")
                continue
            if not test and "test" in path.stem.lower():
                problems.append(f"{shown}: its name says test, but it is trusted as a RELEASE key: test keys go in "
                                f"{folder / 'test'}/")
            keys[key.id] = key
    return keys, problems


def verify_signature(key: Key, signature: bytes, message: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(key.raw).verify(signature, message)
    except InvalidSignature:
        return False
    return True


# --- the manifest's fields -------------------------------------------------------------------------------------------

def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _text_pair(manifest: dict, name: str) -> None:
    value = manifest.get(name)
    if not isinstance(value, dict) or set(value) != {"en", "bn"}:
        raise Refused("bad-package", f"{name}: not {{\"en\": …, \"bn\": …}}, and nothing else")
    for language in ("en", "bn"):
        text = value.get(language)
        if not isinstance(text, str) or not text.strip():
            raise Refused("bad-package", f"{name}: no {language}")
        if len(text) > TEXT_MOST[name]:
            raise Refused("bad-package", f"{name}.{language}: {len(text)} characters, at most {TEXT_MOST[name]}")


def check_fields(manifest: dict) -> None:
    """The field rules of APP-PACKAGE.md, beyond kind and format: Refused("bad-package") at the first one broken."""
    _text_pair(manifest, "name")
    _text_pair(manifest, "summary")
    _text_pair(manifest, "changes")

    publisher = manifest.get("publisher")
    if not isinstance(publisher, dict):
        raise Refused("bad-package", "publisher: not an object")
    if not isinstance(publisher.get("id"), str) or not PUBLISHER_ID.fullmatch(publisher["id"]):
        raise Refused("bad-package", f"publisher.id: {publisher.get('id')!r}")
    if not isinstance(publisher.get("name"), str) or not publisher["name"].strip():
        raise Refused("bad-package", "publisher.name: none")

    bluaos = manifest.get("bluaos")
    if not isinstance(bluaos, dict):
        raise Refused("bad-package", "bluaos: not an object")
    if not _is_int(bluaos.get("generation")) or bluaos["generation"] < 1:
        raise Refused("bad-package", f"bluaos.generation: {bluaos.get('generation')!r}")
    if not _is_int(bluaos.get("min_build")) or bluaos["min_build"] < 0:
        raise Refused("bad-package", f"bluaos.min_build: {bluaos.get('min_build')!r}")
    if not isinstance(bluaos.get("needs_blu"), bool):
        raise Refused("bad-package", f"bluaos.needs_blu: {bluaos.get('needs_blu')!r}")
    if bluaos["needs_blu"]:
        if not _is_int(bluaos.get("min_blu")) or bluaos["min_blu"] < 0:
            raise Refused("bad-package", f"bluaos.min_blu: {bluaos.get('min_blu')!r}")
    elif bluaos.get("min_blu") not in (None, 0):
        raise Refused("bad-package", "bluaos.min_blu without needs_blu")

    entry = manifest.get("entry")
    if not isinstance(entry, dict) or not isinstance(entry.get("run"), str) or _clean_path(entry["run"]) is None:
        raise Refused("bad-package", "entry.run: not a relative path")
    args = entry.get("args")
    if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        raise Refused("bad-package", "entry.args: not a list of strings")

    if not _is_int(manifest.get("installed_size")) or manifest["installed_size"] < 0:
        raise Refused("bad-package", f"installed_size: {manifest.get('installed_size')!r}")
    if not isinstance(manifest.get("test"), bool):
        raise Refused("bad-package", f"test: {manifest.get('test')!r}")
    made = manifest.get("made")
    try:
        if not isinstance(made, str) or datetime.fromisoformat(made).tzinfo is None:
            raise ValueError
    except ValueError:
        raise Refused("bad-package", f"made: not an ISO 8601 time with its offset: {made!r}") from None


def check_access(manifest: dict) -> None:
    access = manifest.get("access")
    if not isinstance(access, list) or not all(isinstance(item, str) for item in access):
        raise Refused("bad-package", "access: not a list of strings")
    unknown = [item for item in access if item not in ACCESS]
    if unknown:
        raise Refused("access-unknown", ", ".join(unknown))


def check_files_field(manifest: dict) -> list[dict]:
    files = manifest.get("files")
    if not isinstance(files, list) or [f.get("name") if isinstance(f, dict) else None for f in files] != list(FILES):
        raise Refused("bad-package", "files: not icon.png then app.tar")
    for entry in files:
        if not _is_int(entry.get("size")) or entry["size"] < 0:
            raise Refused("bad-package", f"files: {entry['name']} size {entry.get('size')!r}")
        if not isinstance(entry.get("sha256"), str) or not HEX64.fullmatch(entry["sha256"]):
            raise Refused("bad-package", f"files: {entry['name']} has no SHA-256")
    return files


# --- app.tar -----------------------------------------------------------------------------------------------------

def _clean_path(name: str) -> str | None:
    """A member path as it lands under /app ("./bin/x" and "bin/x" are the same), or None if it is not relative or
    climbs out (`..`). The empty string is the top folder itself (a "./" entry)."""
    if not name or name.startswith("/") or "\0" in name or "\\" in name:
        return None
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if ".." in parts:
        return None
    return "/".join(parts)


def check_app_tar(stream, manifest: dict) -> None:
    """app.tar's rules (`unsafe-files`): regular files and folders only, relative paths without `..`, none over 255
    bytes, modes 0644 or 0755 (folders 0755); and entry.run in it, executable; and installed_size its files' total."""
    seen: dict[str, tarfile.TarInfo] = {}
    total = 0
    try:
        with tarfile.open(fileobj=stream, mode="r:") as tar:
            for member in tar:
                name = member.name
                if len(name.encode("utf-8", "surrogateescape")) > PATH_MOST:
                    raise Refused("unsafe-files", f"{name[:60]}…: path over {PATH_MOST} bytes")
                path = _clean_path(name)
                if path is None:
                    raise Refused("unsafe-files", f"{name}: not a relative path inside the app")
                mode = member.mode & 0o7777
                if member.isdir():
                    if mode != 0o755:
                        raise Refused("unsafe-files", f"{name}: folder mode {mode:04o}, not 0755")
                elif member.isreg() and not member.issparse():
                    if mode not in (0o644, 0o755):
                        raise Refused("unsafe-files", f"{name}: mode {mode:04o}, not 0644 or 0755")
                    total += member.size
                else:
                    raise Refused("unsafe-files", f"{name}: not a regular file or folder")
                if path in seen:
                    raise Refused("unsafe-files", f"{name}: in app.tar twice")
                seen[path] = member
    except tarfile.TarError as error:
        raise Refused("bad-package", f"app.tar is not an uncompressed tar ({error})") from None
    run = seen.get(_clean_path(manifest["entry"]["run"]))
    if run is None or not run.isreg() or run.mode & 0o7777 != 0o755:
        raise Refused("bad-package", f"entry.run {manifest['entry']['run']}: not an executable file in app.tar")
    if total != manifest["installed_size"]:
        raise Refused("bad-package", f"installed_size {manifest['installed_size']}, but app.tar's files are {total}")


def check_icon(icon: bytes) -> None:
    if len(icon) > ICON_MOST:
        raise Refused("bad-package", f"icon.png is {len(icon)} bytes, at most {ICON_MOST}")
    if icon[:8] != PNG_SIGNATURE or icon[12:16] != b"IHDR" or int.from_bytes(icon[8:12]) != 13:
        raise Refused("bad-package", "icon.png is not a PNG")
    width, height = int.from_bytes(icon[16:20]), int.from_bytes(icon[20:24])
    if (width, height) != (ICON_SIDE, ICON_SIDE):
        raise Refused("bad-package", f"icon.png is {width} x {height}, not {ICON_SIDE} x {ICON_SIDE}")


# --- the whole file ----------------------------------------------------------------------------------------------

@dataclass
class Package:
    """A package that passed every check: what the catalogue needs of it."""
    path: Path
    manifest: dict
    manifest_bytes: bytes
    size: int
    sha256: str
    icon: bytes = field(repr=False)
    icon_sha256: str
    key: Key
    stat: tuple = field(default=(), repr=False)     # (size, mtime_ns, inode, ctime_ns) when it was checked

    @property
    def id(self) -> str:
        return self.manifest["id"]

    @property
    def version(self) -> str:
        return self.manifest["version"]


def _hash_file(path: Path, ranges: dict[str, tuple[int, int]]) -> tuple[int, str, dict[str, str]]:
    """One read from the start: the whole file's size and SHA-256, and each named byte range's SHA-256."""
    whole = hashlib.sha256()
    parts = {name: (start, start + size, hashlib.sha256()) for name, (start, size) in ranges.items()}
    position = 0
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            whole.update(block)
            end = position + len(block)
            view = memoryview(block)
            for start, stop, h in parts.values():
                low, high = max(start, position), min(stop, end)
                if low < high:
                    h.update(view[low - position:high - position])
            position = end
    return position, whole.hexdigest(), {name: h.hexdigest() for name, (_a, _b, h) in parts.items()}


def check_file(path: Path, keys: dict[str, Key]) -> Package:
    """The package at `path`, if every check passes; Refused (code, detail) at the first that does not."""
    path = Path(path)
    try:
        size = path.stat().st_size
    except OSError as error:
        raise Refused("bad-package", str(error)) from None
    if size > FILE_MOST:
        raise Refused("bad-package", f"{size} bytes, at most 1 GiB")

    try:
        with tarfile.open(path, mode="r:") as tar:
            members = tar.getmembers()
            # 1. The first two members are manifest.json and a 64-byte manifest.sig.
            if len(members) < 2 or [m.name for m in members[:2]] != list(MEMBERS[:2]):
                raise Refused("bad-package", "the first members are not manifest.json and manifest.sig")
            head, sig = members[0], members[1]
            if not head.isreg() or head.issparse() or head.size > MANIFEST_MOST:
                raise Refused("bad-package", f"manifest.json is not a file of at most {MANIFEST_MOST} bytes")
            if not sig.isreg() or sig.issparse() or sig.size != SIGNATURE_SIZE:
                raise Refused("bad-package", f"manifest.sig is not {SIGNATURE_SIZE} bytes")
            manifest_bytes = tar.extractfile(head).read()
            signature = tar.extractfile(sig).read()
            try:
                manifest = json.loads(manifest_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise Refused("bad-package", "manifest.json is not JSON in UTF-8") from None
            if not isinstance(manifest, dict):
                raise Refused("bad-package", "manifest.json is not an object")

            # 2. The signature is good for the trusted app key named by `signer`.
            signer = manifest.get("signer")
            if not isinstance(signer, str) or not KEY_ID.fullmatch(signer):
                raise Refused("untrusted-signer", f"signer {signer!r} is not a key id")
            key = keys.get(signer)
            if key is None:
                raise Refused("untrusted-signer", f"no trusted app key {signer}")
            if not verify_signature(key, signature, manifest_bytes):
                raise Refused("signature-invalid", f"manifest.sig is not {signer}'s signature of manifest.json")
            if manifest.get("test") is not key.test:
                raise Refused("test-mismatch", f"signed with {'a test' if key.test else 'a release'} key "
                                               f"({key.source}), but \"test\" is {manifest.get('test')!r}")

            # 3. kind and format.
            if manifest.get("kind") != "app":
                raise Refused("bad-package", f"kind {manifest.get('kind')!r}, not \"app\"")
            if manifest.get("format") != 1 or isinstance(manifest.get("format"), bool):
                raise Refused("bad-package", f"format {manifest.get('format')!r}, not 1")

            # 4. id and version: valid, and the ones the file is named for.
            app_id, version = manifest.get("id"), manifest.get("version")
            if not valid_id(app_id):
                raise Refused("bad-package", f"id {app_id!r} is not an app id")
            if not valid_version(version):
                raise Refused("bad-package", f"version {version!r} is not MAJOR.MINOR.PATCH")
            if path.name != f"{app_id}-{version}.bluapp":
                raise Refused("wrong-package", f"the file is named {path.name}, the manifest is {app_id} {version}")

            # 5. The other field rules, then every access known.
            check_fields(manifest)
            check_access(manifest)

            # 6. The other members are exactly `files`, in order, each its size and SHA-256.
            files = check_files_field(manifest)
            rest = members[2:]
            if [m.name for m in rest] != list(FILES):
                raise Refused("bad-package", f"the members after the signature are {[m.name for m in rest]}, "
                                             f"not {list(FILES)}")
            for member, entry in zip(rest, files):
                if not member.isreg() or member.issparse():
                    raise Refused("bad-package", f"{member.name} is not a regular file")
                if member.size != entry["size"]:
                    raise Refused("bad-package", f"{member.name} is {member.size} bytes, the manifest says "
                                                 f"{entry['size']}")
            icon_member, app_member = rest
            if icon_member.size > ICON_MOST:
                raise Refused("bad-package", f"icon.png is {icon_member.size} bytes, at most {ICON_MOST}")
            whole_size, whole_sha, digests = _hash_file(
                path, {m.name: (m.offset_data, m.size) for m in rest})
            if whole_size != size:
                raise Refused("bad-package", "the file changed while it was read")
            for entry in files:
                if digests[entry["name"]] != entry["sha256"]:
                    raise Refused("bad-package", f"{entry['name']}'s SHA-256 is not the manifest's")
            icon = tar.extractfile(icon_member).read()
            if hashlib.sha256(icon).hexdigest() != files[0]["sha256"]:
                raise Refused("bad-package", "icon.png changed while it was read")
            check_icon(icon)

            # 7. app.tar keeps its rules.
            check_app_tar(tar.extractfile(app_member), manifest)
    except tarfile.TarError as error:
        raise Refused("bad-package", f"not an uncompressed tar ({error})") from None
    except OSError as error:
        raise Refused("bad-package", f"could not be read ({error})") from None

    return Package(path=path, manifest=manifest, manifest_bytes=manifest_bytes, size=size, sha256=whole_sha,
                   icon=icon, icon_sha256=files[0]["sha256"], key=key)
