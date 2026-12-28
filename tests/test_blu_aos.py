"""The server and Blu AOS's own checker (bluaos/appkg.py, in a bluaos-layer clone) agree: whatever the server lists,
Blu AOS takes, and a package made with Blu AOS's own `pack` (as Builder 1 makes them) is listed.

The server may refuse more than Blu AOS does (it checks some contract rules appkg leaves out: `changes` required,
`made` with its offset, the file name, `test` matching its key), never less. Skipped without a clone; set
BLUAOS_LAYER if it is not ~/bluaos-layer.
"""

import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from blu_appserver import package as pkg
from tests.sample import APP_ID, DELETE, TestKey, app_file, build, png, DEFAULT_APP

LAYER = Path(os.environ.get("BLUAOS_LAYER", Path.home() / "bluaos-layer"))
try:
    if str(LAYER) not in sys.path:
        sys.path.append(str(LAYER))
    from bluaos import appkg
except ImportError:
    appkg = None

VARIANTS = {
    "good": {},
    "no needs_blu": {"changes": {"bluaos": {"needs_blu": False, "min_blu": DELETE}}},
    "every access": {"changes": {"access": sorted(pkg.ACCESS)}},
    "unknown access": {"changes": {"access": ["vault"]}},
    "agent": {"changes": {"kind": "agent"}},
    "format 2": {"changes": {"format": 2}},
    "bad id": {"app_id": "com.example"},
    "bad version": {"version": "1.0"},
    "no bn name": {"changes": {"name": {"bn": DELETE}}},
    "extra language": {"changes": {"name": {"ar": "x"}}},
    "long name": {"changes": {"name": {"en": "x" * 41}}},
    "no changes": {"changes": {"changes": DELETE}},
    "bad publisher": {"changes": {"publisher": {"id": "X"}}},
    "no generation": {"changes": {"bluaos": {"generation": DELETE}}},
    "absolute entry": {"changes": {"entry": {"run": "/bin/sh"}}},
    "missing entry": {"changes": {"entry": {"run": "bin/none"}}},
    "wrong installed_size": {"changes": {"installed_size": 1}},
    "made without offset": {"changes": {"made": "2026-11-04T18:00:00"}},
    "small icon": {"icon": png(128, 128)},
    "symlink": {"app": DEFAULT_APP + (app_file("bin/l", kind=tarfile.SYMTYPE, linkname="/etc/passwd"),)},
    "mode 0777": {"app": DEFAULT_APP + (app_file("lib/x", b"", 0o777),), "changes": {}},
    "dotdot": {"app": DEFAULT_APP + (app_file("../x", b""),)},
    "backslash": {"app": DEFAULT_APP + (app_file("lib\\x", b""),)},
    "extra member": {"members": lambda p: p + [("extra", b"x")]},
    "unknown signer": {"key": "other"},
    "test key says not test": {"test": False},
    "tampered manifest": {"members": lambda p: [("manifest.json", p[0][1].replace(b"29", b"28"))] + p[1:]},
}


@unittest.skipIf(appkg is None, f"no bluaos-layer clone with bluaos/appkg.py at {LAYER}")
class Agreement(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="blu-appserver-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.key = TestKey()
        self.key.save_public(self.root / "keys")
        self.ours, _ = pkg.load_keys(self.root / "keys")
        self.theirs = appkg.trusted_keys(self.root / "keys", test=True)

    def verdicts(self, path: Path) -> tuple[str, str]:
        try:
            pkg.check_file(path, self.ours)
            ours = "ok"
        except pkg.Refused as refused:
            ours = refused.code
        try:
            appkg.check(path, keys=self.theirs)
            theirs = "ok"
        except appkg.Refused as refused:
            theirs = refused.code
        return ours, theirs

    def test_the_same_keys_from_the_same_folder(self):
        self.assertEqual({k: v.test for k, v in self.ours.items()}, {k: v[1] for k, v in self.theirs.items()})
        self.assertEqual(set(self.ours), {self.key.id})

    def test_what_the_server_lists_blu_aos_takes(self):
        stricter = []
        for label, variant in VARIANTS.items():
            variant = dict(variant)
            key = TestKey() if variant.pop("key", None) == "other" else self.key
            folder = self.root / "packages" / label.replace(" ", "-")
            path = build(folder, key, **variant)
            ours, theirs = self.verdicts(path)
            with self.subTest(label, ours=ours, theirs=theirs):
                if ours == "ok":
                    self.assertEqual(theirs, "ok", "the server lists what Blu AOS refuses")
                if theirs != "ok":
                    self.assertNotEqual(ours, "ok")
            if ours != "ok" and theirs == "ok":
                stricter.append(label)
        # Where the server is stricter than appkg, by the contract's own words (README.md of this repository).
        self.assertEqual(sorted(stricter), sorted(["no changes", "made without offset", "test key says not test"]))

    def test_a_package_made_by_blu_aos_pack_is_listed(self):
        private = self.key.private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption())
        hello = LAYER / "tests" / "data" / "apps" / "hello"
        meta = json.loads((hello / "app.json").read_text())
        meta["changes"] = {"en": "First version.", "bn": "প্রথম সংস্করণ।"}
        out = self.root / "packages"
        out.mkdir(parents=True)
        path = appkg.pack(meta, (hello / "icon.png").read_bytes(), hello / "tree", private, out, test=True)
        package = pkg.check_file(path, self.ours)
        self.assertEqual((package.id, package.version), ("com.oceanblu.hello", "1.0.0"))
        self.assertEqual(self.verdicts(path), ("ok", "ok"))

    def test_without_changes_blu_aos_pack_makes_one_the_server_refuses(self):
        """The contract's test app has no `changes`; APP-PACKAGE.md requires it (and the catalogue lists it)."""
        private = self.key.private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption())
        hello = LAYER / "tests" / "data" / "apps" / "hello"
        meta = json.loads((hello / "app.json").read_text())
        out = self.root / "packages"
        out.mkdir(parents=True)
        path = appkg.pack(meta, (hello / "icon.png").read_bytes(), hello / "tree", private, out, test=True)
        self.assertEqual(self.verdicts(path), ("bad-package", "ok"))


if __name__ == "__main__":
    unittest.main()
