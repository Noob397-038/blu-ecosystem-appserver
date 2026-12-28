"""The catalogue: what the server lists, built from its folder and rebuilt whenever the folder changes.

    /srv/blu-apps/
      packages/          the .bluapp files, `<id>-<version>.bluapp` (Builder 1 copies them in)
      keys/              the trusted app public keys: release keys `*.pub`, TEST keys `test/*.pub` (as Blu AOS's own
                         bluaos/data/app-keys/, so `bluaos.appkg --keys` and the probe read the same folder)
      withdrawn.json     {"<id>": ["<version>", …]}: versions taken back, answered 410 (optional)
      categories.json    {"<id>": "<category>"}: the App Library category of each app (optional; default "tools")
      published.json     written by the server: the SHA-256 each id and version was first listed with

Every package is checked (package.check_file) before it is listed; one that fails is never listed, and why is logged,
once. A file still being copied in is left until it has been still for `settle` seconds. A version once listed is never
listed again with other bytes (README.md of the contract): a changed file for a listed id and version is refused.

The folder is polled (the standard library has no inotify): each poll only stats it, and a package is read again only
when its file (size, times, inode) or the keys change. The list the HTTP side reads is one immutable Snapshot, swapped
in whole, so a request never sees half a rescan.
"""

import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import package as pkg

log = logging.getLogger("blu-appserver")

CATEGORIES = ("documents", "communication", "meetings", "finance", "operations", "tools")
DEFAULT_CATEGORY = "tools"


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _stat_sig(st: os.stat_result) -> tuple:
    return (st.st_size, st.st_mtime_ns, st.st_ino, st.st_ctime_ns)


def bluaos_tuple(text: str) -> tuple[int, int, int, int]:
    """Blu AOS's own version, A.B.C.D (docs/VERSIONING.md). ValueError if it is not one."""
    parts = text.split(".") if isinstance(text, str) else []
    if len(parts) != 4 or not all(p.isascii() and p.isdigit() and len(p) <= 6 for p in parts):
        raise ValueError(f"not a Blu AOS version: {text!r}")
    return tuple(int(p) for p in parts)


def runs_on(needs: dict, bluaos: tuple[int, int, int, int]) -> bool:
    """Whether Blu AOS A.B.C.D can run an app that needs `needs` (the manifest's `bluaos`): its generation A, at least
    build C, and, if it needs Blu, Blu inside (B = 2) of at least build D."""
    generation, kind, build, blu = bluaos
    if generation != needs["generation"] or build < needs["min_build"]:
        return False
    if needs["needs_blu"] and (kind != 2 or blu < needs.get("min_blu", 0)):
        return False
    return True


def listing(package: pkg.Package, category: str) -> dict:
    """The app object of CATALOGUE-API.md: every field but category, size, sha256, icon and package copied from the
    signed manifest."""
    m = package.manifest
    base = f"/apps/{m['id']}/{m['version']}"
    return {
        "id": m["id"],
        "version": m["version"],
        "name": m["name"],
        "summary": m["summary"],
        "changes": m["changes"],
        "category": category,
        "publisher": m["publisher"],
        "access": m["access"],
        "bluaos": m["bluaos"],
        "size": package.size,
        "installed_size": m["installed_size"],
        "sha256": package.sha256,
        "signer": m["signer"],
        "test": m["test"],
        "icon": {"path": f"{base}/icon.png", "sha256": package.icon_sha256},
        "package": f"{base}/package",
        "made": m["made"],
    }


@dataclass(frozen=True)
class Snapshot:
    """One whole state of the catalogue, never changed once made."""
    ready: bool = False
    updated: str = ""
    apps: dict = field(default_factory=dict)          # id -> [Package], newest first
    entries: dict = field(default_factory=dict)       # (id, version) -> listing dict
    withdrawn: dict = field(default_factory=dict)     # id -> frozenset of versions

    def package(self, app_id: str, version: str) -> pkg.Package | None:
        for candidate in self.apps.get(app_id, ()):
            if candidate.version == version:
                return candidate
        return None

    def is_withdrawn(self, app_id: str, version: str) -> bool:
        return version in self.withdrawn.get(app_id, ())

    def offered(self, app_id: str) -> list[pkg.Package]:
        """Every version of one app that is not withdrawn, newest first."""
        return [p for p in self.apps.get(app_id, ()) if not self.is_withdrawn(app_id, p.version)]

    def newest(self, bluaos: tuple | None = None) -> list[dict]:
        """The newest version of every app; with `bluaos`, the newest that Blu AOS version can run."""
        chosen = []
        for app_id in sorted(self.apps):
            for candidate in self.offered(app_id):
                if bluaos is None or runs_on(candidate.manifest["bluaos"], bluaos):
                    chosen.append(self.entries[(app_id, candidate.version)])
                    break
        return chosen


class _JsonFile:
    """A small JSON file read again only when it changes; a broken one is logged once and the last good value kept."""

    def __init__(self, path: Path, empty):
        self.path, self.empty = path, empty
        self.value, self._sig = empty, None

    def read(self, parse) -> bool:
        """Re-read if changed; True if the value changed."""
        try:
            sig = _stat_sig(self.path.stat())
        except FileNotFoundError:
            sig = None
        except OSError as error:
            if self._sig != "error":
                log.error("%s: cannot be read (%s)", self.path, error)
            self._sig = "error"
            return False
        if sig == self._sig:
            return False
        self._sig = sig
        if sig is None:
            changed, self.value = self.value != self.empty, self.empty
            return changed
        try:
            value = parse(json.loads(self.path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as error:
            log.error("%s: not used, it is not what it should be (%s); keeping what it said before", self.path, error)
            return False
        changed, self.value = value != self.value, value
        return changed


def _parse_withdrawn(data) -> dict:
    if not isinstance(data, dict):
        raise ValueError('not {"<id>": ["<version>", …]}')
    withdrawn = {}
    for app_id, versions in data.items():
        if not pkg.valid_id(app_id) or not isinstance(versions, list) \
                or not all(pkg.valid_version(v) for v in versions):
            raise ValueError(f"{app_id!r}: not an app id with a list of versions")
        withdrawn[app_id] = frozenset(versions)
    return withdrawn


def _parse_categories(data) -> dict:
    if not isinstance(data, dict):
        raise ValueError('not {"<id>": "<category>"}')
    for app_id, category in data.items():
        if not pkg.valid_id(app_id) or category not in CATEGORIES:
            raise ValueError(f"{app_id!r}: {category!r} is not one of {', '.join(CATEGORIES)}")
    return dict(data)


class Catalogue:
    def __init__(self, root: Path, poll: float = 2.0, settle: float = 3.0):
        self.root = Path(root)
        self.packages_dir = self.root / "packages"
        self.keys_dir = self.root / "keys"
        self.poll, self.settle = poll, settle
        self.snapshot = Snapshot()
        self._withdrawn = _JsonFile(self.root / "withdrawn.json", {})
        self._categories = _JsonFile(self.root / "categories.json", {})
        self._published_path = self.root / "published.json"
        self._published = self._load_published()
        self._keys: dict[str, pkg.Key] = {}
        self._keys_sig = None
        self._checked: dict[str, tuple[tuple, object]] = {}     # file name -> (stat sig, Package | Refused)
        self._waiting: set[str] = set()
        self._no_category: set[str] = set()
        self._republished: set[tuple[str, str]] = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # --- published.json ---------------------------------------------------------------------------------------

    def _load_published(self) -> dict:
        try:
            data = json.loads(self._published_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and all(isinstance(v, str) for v in data.values()):
                return data
            log.error("%s: not {\"<id> <version>\": \"<sha256>\"}; starting a new record", self._published_path)
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as error:
            log.error("%s: cannot be read (%s); starting a new record", self._published_path, error)
        return {}

    def _save_published(self) -> None:
        part = self._published_path.with_name(".published.json.part")
        try:
            part.write_text(json.dumps(self._published, indent=1, sort_keys=True) + "\n", encoding="utf-8")
            part.replace(self._published_path)
        except OSError as error:
            log.error("%s: cannot be written (%s)", self._published_path, error)

    # --- keys ---------------------------------------------------------------------------------------------------

    def _keys_changed(self) -> bool:
        try:
            sig = tuple(sorted((str(p), _stat_sig(p.stat()))
                               for p in [*self.keys_dir.glob("*.pub"), *self.keys_dir.glob("test/*.pub")]))
        except OSError:
            sig = ()
        if sig == self._keys_sig:
            return False
        self._keys_sig = sig
        keys, problems = pkg.load_keys(self.keys_dir)
        for problem in problems:
            log.error("key %s", problem)
        if not keys:
            log.warning("no trusted app keys in %s: no package can be listed", self.keys_dir)
        for key in keys.values():
            log.info("trusted app key %s (%s%s)", key.id, key.source, ", TEST" if key.test else "")
        self._keys = keys
        return True

    # --- the scan -----------------------------------------------------------------------------------------------

    def _files(self) -> dict[str, os.stat_result]:
        found = {}
        try:
            entries = list(os.scandir(self.packages_dir))
        except OSError as error:
            log.error("%s: cannot be read (%s)", self.packages_dir, error)
            return found
        for entry in entries:
            if entry.name.startswith(".") or not entry.name.endswith(".bluapp"):
                continue
            try:
                st = entry.stat()
            except OSError:
                continue
            if entry.is_file():
                found[entry.name] = st
        return found

    def _check(self, name: str, st: os.stat_result) -> object | None:
        """A file's result: the Package, or the Refused; None if it is not settled yet (still being copied)."""
        sig = _stat_sig(st)
        cached = self._checked.get(name)
        if cached is not None and cached[0] == sig:
            return cached[1]
        if time.time() - st.st_mtime < self.settle:
            if name not in self._waiting:
                log.info("%s: waiting until it has been still for %g s", name, self.settle)
                self._waiting.add(name)
            return None
        path = self.packages_dir / name
        started = time.monotonic()
        try:
            result: object = pkg.check_file(path, self._keys)
        except pkg.Refused as refused:
            result = refused
        except Exception as error:                # one odd file must never keep the others from being listed
            log.exception("%s: the check itself failed", name)
            result = pkg.Refused("bad-package", f"could not be checked ({type(error).__name__}: {error})")
        try:
            after = _stat_sig(path.stat())
        except OSError:
            after = None
        if after != sig:                          # it changed while it was read: look again on the next poll
            return None
        self._waiting.discard(name)
        if isinstance(result, pkg.Package):
            result.stat = sig
            log.info("%s: good (%s %s, %d bytes, signed by %s%s, %.1f s)", name, result.id, result.version,
                     result.size, result.key.id, ", TEST" if result.key.test else "", time.monotonic() - started)
        else:
            log.warning("%s: NOT LISTED: %s", name, result)
        self._checked[name] = (sig, result)
        return result

    def scan(self) -> bool:
        """Look at the folder once; True if what is listed changed."""
        with self._lock:
            if self._keys_changed():
                self._checked.clear()               # every package is checked again against the new keys
            files = self._files()
            for gone in set(self._checked) - set(files):
                log.info("%s: gone from the folder", gone)
                del self._checked[gone]
            self._waiting &= set(files)
            self._categories.read(_parse_categories)
            if self._withdrawn.read(_parse_withdrawn):
                log.info("withdrawn: %s", json.dumps({k: sorted(v) for k, v in self._withdrawn.value.items()}))

            good: list[pkg.Package] = []
            for name, st in sorted(files.items()):
                result = self._check(name, st)
                if isinstance(result, pkg.Package):
                    good.append(result)

            published_changed = False
            apps: dict[str, list[pkg.Package]] = {}
            for package in good:
                key = f"{package.id} {package.version}"
                first = self._published.get(key)
                if first is None:
                    self._published[key] = package.sha256
                    published_changed = True
                elif first != package.sha256:
                    if (package.path.name, package.sha256) not in self._republished:
                        self._republished.add((package.path.name, package.sha256))
                        log.warning("%s: NOT LISTED: republished: %s %s was listed before with SHA-256 %s, this file "
                                    "is %s (a version is never published again with other bytes: give it a new "
                                    "version; if the old one never left this server, remove its line in %s)",
                                    package.path.name, package.id, package.version, first, package.sha256,
                                    self._published_path)
                    continue
                apps.setdefault(package.id, []).append(package)
            if published_changed:
                self._save_published()

            entries = {}
            for app_id, versions in apps.items():
                versions.sort(key=lambda p: pkg.version_tuple(p.version), reverse=True)
                category = self._categories.value.get(app_id)
                if category is None:
                    category = DEFAULT_CATEGORY
                    if app_id not in self._no_category:
                        self._no_category.add(app_id)
                        log.warning("%s: no category in %s; listed as %r", app_id, self._categories.path, category)
                for package in versions:
                    entries[(app_id, package.version)] = listing(package, category)

            old = self.snapshot
            withdrawn = dict(self._withdrawn.value)
            changed = not old.ready or entries != old.entries or withdrawn != old.withdrawn
            # The same list from other files (one copied in again, byte for byte) still needs the new files' stats,
            # or a download would find its file "changed under the list" for ever.
            files_moved = _served(apps) != _served(old.apps)
            if changed or files_moved:
                self.snapshot = Snapshot(ready=True, updated=now_iso() if changed else old.updated, apps=apps,
                                         entries=entries, withdrawn=withdrawn)
            if changed:
                log.info("list %s: %d apps, %d versions", "changed" if old.ready else "ready", len(apps), len(entries))
            return changed

    # --- the polling thread -------------------------------------------------------------------------------------

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.scan()
            except Exception:                                    # never let one bad scan stop the catalogue
                log.exception("scan failed; trying again in %g s", self.poll)
            self._stop.wait(self.poll)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="catalogue", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)


def _served(apps: dict) -> dict:
    return {(p.id, p.version): (str(p.path), p.stat) for versions in apps.values() for p in versions}
