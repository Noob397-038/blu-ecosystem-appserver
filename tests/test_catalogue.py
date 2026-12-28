"""The catalogue: built from the folder, rebuilt when it changes, never listing a package that fails."""

import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from blu_appserver.catalogue import Catalogue, bluaos_tuple, runs_on
from tests.sample import APP_ID, DELETE, TestKey, build

OLD = time.time() - 3600


def settle(path: Path) -> Path:
    os.utime(path, (OLD, OLD))
    return path


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="blu-appserver-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.key = TestKey()
        self.keyfile = self.key.save_public(self.root / "keys")
        (self.root / "packages").mkdir()
        self.catalogue = Catalogue(self.root, poll=0.1, settle=0)

    def add(self, **kwargs) -> Path:
        return build(self.root / "packages", kwargs.pop("key", self.key), **kwargs)

    def listed(self) -> dict:
        return {(e["id"], e["version"]) for e in self.catalogue.snapshot.entries.values()}

    def scan(self):
        with self.assertLogs("blu-appserver", "INFO") as logs:
            self.catalogue.scan()
        return "\n".join(logs.output)


class Building(Base):
    def test_lists_good_packages_and_logs_why_a_bad_one_is_not(self):
        self.add()
        self.add(version="1.1.0", changes={"access": ["vault"]})
        output = self.scan()
        self.assertEqual(self.listed(), {(APP_ID, "1.0.0")})
        self.assertIn("com.example.sample-1.1.0.bluapp: NOT LISTED: access-unknown: vault", output)
        self.assertTrue(self.catalogue.snapshot.ready)

    def test_a_failure_is_logged_once(self):
        self.add(changes={"kind": "agent"})
        self.scan()
        with self.assertNoLogs("blu-appserver", "INFO"):
            self.catalogue.scan()

    def test_a_check_that_breaks_on_one_file_lists_the_others(self):
        from unittest import mock
        from blu_appserver import package as pkg
        real = pkg.check_file
        def odd(path, keys):
            if path.name.startswith("com.example.odd"):
                raise RuntimeError("something unforeseen")
            return real(path, keys)
        self.add()
        self.add(app_id="com.example.odd")
        with mock.patch("blu_appserver.package.check_file", odd):
            output = self.scan()
        self.assertIn("the check itself failed", output)
        self.assertEqual(self.listed(), {(APP_ID, "1.0.0")})

    def test_other_files_are_ignored(self):
        (self.root / "packages" / "notes.txt").write_text("x")
        (self.root / "packages" / ".com.example.sample-1.0.0.bluapp.part").write_text("x")
        self.add()
        self.scan()
        self.assertEqual(self.listed(), {(APP_ID, "1.0.0")})

    def test_no_keys_lists_nothing(self):
        self.keyfile.unlink()
        self.add()
        self.assertIn("no trusted app keys", self.scan())
        self.assertEqual(self.listed(), set())

    def test_versions_newest_first(self):
        for version in ("1.9.0", "1.10.0", "1.2.3"):
            self.add(version=version)
        self.scan()
        self.assertEqual([p.version for p in self.catalogue.snapshot.offered(APP_ID)], ["1.10.0", "1.9.0", "1.2.3"])

    def test_listing_object(self):
        path = self.add()
        self.scan()
        entry = self.catalogue.snapshot.entries[(APP_ID, "1.0.0")]
        self.assertEqual(set(entry), {"id", "version", "name", "summary", "changes", "category", "publisher",
                                      "access", "bluaos", "size", "installed_size", "sha256", "signer", "test",
                                      "icon", "package", "made"})
        self.assertEqual(entry["size"], path.stat().st_size)
        self.assertEqual(entry["package"], f"/apps/{APP_ID}/1.0.0/package")
        self.assertEqual(entry["icon"]["path"], f"/apps/{APP_ID}/1.0.0/icon.png")
        self.assertEqual(entry["signer"], self.key.id)
        self.assertIs(entry["test"], True)
        self.assertEqual(entry["category"], "tools")


class Rescanning(Base):
    def test_a_new_file_and_a_removed_one(self):
        self.add()
        self.scan()
        second = self.add(version="1.1.0")
        self.assertTrue(self.catalogue.scan())
        self.assertIn((APP_ID, "1.1.0"), self.listed())
        updated = self.catalogue.snapshot.updated
        second.unlink()
        self.assertIn("gone from the folder", self.scan())
        self.assertEqual(self.listed(), {(APP_ID, "1.0.0")})
        self.assertTrue(updated)

    def test_nothing_changed_keeps_the_same_snapshot(self):
        self.add()
        self.scan()
        before = self.catalogue.snapshot
        self.assertFalse(self.catalogue.scan())
        self.assertIs(self.catalogue.snapshot, before)

    def test_a_file_still_being_copied_waits(self):
        self.catalogue.settle = 60
        path = self.add()
        self.assertIn("waiting until it has been still", self.scan())
        self.assertEqual(self.listed(), set())
        settle(path)
        self.scan()
        self.assertEqual(self.listed(), {(APP_ID, "1.0.0")})

    def test_the_same_bytes_copied_again_are_served_from_the_new_file(self):
        path = self.add()
        self.scan()
        first = self.catalogue.snapshot
        copy = path.with_name("x")
        shutil.copy(path, copy)
        copy.replace(path)
        self.assertFalse(self.catalogue.scan())          # the list is the same ...
        self.assertIsNot(self.catalogue.snapshot, first)  # ... but from the new file
        self.assertEqual(self.catalogue.snapshot.updated, first.updated)
        self.assertEqual(self.catalogue.snapshot.package(APP_ID, "1.0.0").stat[2], path.stat().st_ino)

    def test_a_removed_key_takes_its_packages_out(self):
        self.add()
        self.scan()
        self.keyfile.unlink()
        self.scan()
        self.assertEqual(self.listed(), set())

    def test_a_new_key_lets_its_packages_in(self):
        other = TestKey()
        self.add(key=other, app_id="com.example.other")
        self.scan()
        self.assertEqual(self.listed(), set())
        other.save_public(self.root / "keys")
        self.scan()
        self.assertEqual(self.listed(), {("com.example.other", "1.0.0")})


class Published(Base):
    def test_a_version_is_never_listed_again_with_other_bytes(self):
        self.add()
        self.scan()
        record = json.loads((self.root / "published.json").read_text())
        self.assertEqual(list(record), [f"{APP_ID} 1.0.0"])
        self.add(changes={"made": "2026-11-05T09:00:00+06:00"})      # the same version, other bytes
        output = self.scan()
        self.assertIn("NOT LISTED: republished", output)
        self.assertEqual(self.listed(), set())

    def test_the_record_survives_a_restart(self):
        self.add()
        self.scan()
        self.add(changes={"made": "2026-11-05T09:00:00+06:00"})
        catalogue = Catalogue(self.root, settle=0)
        with self.assertLogs("blu-appserver", "INFO") as logs:
            catalogue.scan()
        self.assertIn("republished", "\n".join(logs.output))
        self.assertEqual(catalogue.snapshot.entries, {})


class WithdrawnAndCategories(Base):
    def test_withdrawn_versions_are_not_offered(self):
        self.add()
        self.add(version="1.1.0")
        (self.root / "withdrawn.json").write_text(json.dumps({APP_ID: ["1.1.0"]}))
        self.scan()
        snapshot = self.catalogue.snapshot
        self.assertTrue(snapshot.is_withdrawn(APP_ID, "1.1.0"))
        self.assertEqual([p.version for p in snapshot.offered(APP_ID)], ["1.0.0"])
        self.assertEqual([e["version"] for e in snapshot.newest()], ["1.0.0"])

    def test_a_change_to_withdrawn_is_seen(self):
        self.add()
        self.scan()
        (self.root / "withdrawn.json").write_text(json.dumps({APP_ID: ["1.0.0"]}))
        self.assertTrue(self.catalogue.scan())
        self.assertEqual(self.catalogue.snapshot.newest(), [])
        (self.root / "withdrawn.json").unlink()
        self.assertTrue(self.catalogue.scan())
        self.assertEqual(len(self.catalogue.snapshot.newest()), 1)

    def test_a_broken_withdrawn_file_keeps_what_it_said(self):
        self.add()
        path = self.root / "withdrawn.json"
        path.write_text(json.dumps({APP_ID: ["1.0.0"]}))
        self.scan()
        path.write_text("{broken")
        os.utime(path, (OLD, OLD))
        self.assertIn("keeping what it said before", self.scan())
        self.assertTrue(self.catalogue.snapshot.is_withdrawn(APP_ID, "1.0.0"))

    def test_categories(self):
        self.add()
        (self.root / "categories.json").write_text(json.dumps({APP_ID: "documents"}))
        self.scan()
        self.assertEqual(self.catalogue.snapshot.newest()[0]["category"], "documents")
        (self.root / "categories.json").write_text(json.dumps({APP_ID: "games"}))
        os.utime(self.root / "categories.json", (OLD, OLD))
        self.assertIn("not one of", self.scan())
        self.assertEqual(self.catalogue.snapshot.newest()[0]["category"], "documents")


class Compatibility(Base):
    NEEDS = {"generation": 1, "min_build": 29, "needs_blu": True, "min_blu": 6}

    def test_runs_on(self):
        self.assertTrue(runs_on(self.NEEDS, (1, 2, 29, 6)))
        self.assertTrue(runs_on(self.NEEDS, (1, 2, 40, 12)))
        self.assertFalse(runs_on(self.NEEDS, (2, 2, 40, 12)))     # another generation
        self.assertFalse(runs_on(self.NEEDS, (1, 2, 28, 12)))     # an older build
        self.assertFalse(runs_on(self.NEEDS, (1, 1, 40, 0)))      # no Blu inside
        self.assertFalse(runs_on(self.NEEDS, (1, 2, 40, 5)))      # an older Blu
        no_blu = {"generation": 1, "min_build": 29, "needs_blu": False}
        self.assertTrue(runs_on(no_blu, (1, 1, 29, 0)))
        self.assertTrue(runs_on(no_blu, (1, 2, 29, 3)))

    def test_bluaos_versions(self):
        self.assertEqual(bluaos_tuple("1.2.29.6"), (1, 2, 29, 6))
        for text in ("1.2.29", "1.2.29.6.1", "1.2.x.6", "", "1.2.29.6 ", "١.2.29.6"):
            with self.assertRaises(ValueError):
                bluaos_tuple(text)

    def test_the_newest_version_that_blu_aos_can_run(self):
        self.add(version="1.0.0", changes={"bluaos": {"min_build": 20}})
        self.add(version="2.0.0", changes={"bluaos": {"min_build": 40}})
        self.add(app_id="com.example.noblu", changes={"bluaos": {"needs_blu": False, "min_blu": DELETE}})
        self.scan()
        newest = self.catalogue.snapshot.newest
        self.assertEqual({(e["id"], e["version"]) for e in newest()},
                         {(APP_ID, "2.0.0"), ("com.example.noblu", "1.0.0")})
        self.assertEqual({(e["id"], e["version"]) for e in newest((1, 2, 30, 6))},
                         {(APP_ID, "1.0.0"), ("com.example.noblu", "1.0.0")})
        self.assertEqual({(e["id"], e["version"]) for e in newest((1, 1, 45, 0))}, {("com.example.noblu", "1.0.0")})
        self.assertEqual(newest((1, 2, 10, 6)), [])


if __name__ == "__main__":
    unittest.main()
