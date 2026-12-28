"""package.check_file: a good package passes, and every rule of APP-PACKAGE.md refuses with its code."""

import gzip
import hashlib
import tarfile
import tempfile
import unittest
from pathlib import Path

from blu_appserver import package as pkg
from tests.sample import APP_ID, DEFAULT_APP, DELETE, TestKey, app_file, build, png


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = TestKey()
        cls.release_key = TestKey()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="blu-appserver-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.keydir = self.tmp / "keys"
        self.key.save_public(self.keydir)
        self.keys, problems = pkg.load_keys(self.keydir)
        self.assertEqual(problems, [])

    def build(self, **kwargs) -> Path:
        return build(self.tmp / "packages", kwargs.pop("key", self.key), **kwargs)

    def refused(self, path: Path, code: str, keys=None) -> pkg.Refused:
        with self.assertRaises(pkg.Refused) as caught:
            pkg.check_file(path, self.keys if keys is None else keys)
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        return caught.exception


class GoodPackage(Base):
    def test_a_good_package_passes_with_its_facts(self):
        path = self.build()
        package = pkg.check_file(path, self.keys)
        data = path.read_bytes()
        self.assertEqual(package.size, len(data))
        self.assertEqual(package.sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(package.icon, png())
        self.assertEqual(package.icon_sha256, hashlib.sha256(png()).hexdigest())
        self.assertEqual((package.id, package.version), (APP_ID, "1.0.0"))
        self.assertTrue(package.key.test)
        self.assertEqual(package.manifest["name"]["bn"], "নমুনা")

    def test_a_release_key_signs_a_package_that_is_not_test(self):
        self.release_key.save_public(self.keydir, test=False)
        keys, _ = pkg.load_keys(self.keydir)
        package = pkg.check_file(self.build(key=self.release_key, test=False), keys)
        self.assertFalse(package.key.test)

    def test_a_folder_entry_dot_slash_and_dot_slash_paths_are_relative(self):
        app = (app_file("."), app_file("./bin"), app_file("./bin/sample", b"#!/bin/sh\n", 0o755))
        pkg.check_file(self.build(app=app, changes={"installed_size": 10}), self.keys)

    def test_no_needs_blu_needs_no_min_blu(self):
        pkg.check_file(self.build(changes={"bluaos": {"needs_blu": False, "min_blu": DELETE}}), self.keys)

    def test_unknown_fields_are_ignored(self):
        pkg.check_file(self.build(changes={"something_new": {"x": 1}}), self.keys)


class Signature(Base):
    def test_an_unknown_signer(self):
        self.refused(self.build(key=TestKey()), "untrusted-signer")

    def test_a_signer_that_is_not_a_key_id(self):
        self.refused(self.build(changes={"signer": "not-hex"}), "untrusted-signer")

    def test_a_manifest_changed_after_signing(self):
        def tamper(parts):
            head = parts[0][1].replace(b'"min_build": 29', b'"min_build": 28')
            return [("manifest.json", head)] + parts[1:]
        self.refused(self.build(members=tamper), "signature-invalid")

    def test_a_signature_by_another_key_for_the_named_signer(self):
        other = TestKey()
        def resign(parts):
            return [parts[0], ("manifest.sig", other.sign(parts[0][1]))] + parts[2:]
        self.refused(self.build(members=resign), "signature-invalid")

    def test_a_test_key_package_must_say_test(self):
        self.refused(self.build(test=False), "test-mismatch")

    def test_a_release_key_package_must_not_say_test(self):
        self.release_key.save_public(self.keydir, test=False)
        keys, _ = pkg.load_keys(self.keydir)
        self.refused(self.build(key=self.release_key, test=True), "test-mismatch", keys)


class Members(Base):
    def test_not_a_tar(self):
        path = self.tmp / f"{APP_ID}-1.0.0.bluapp"
        path.write_bytes(b"hello" * 1000)
        self.refused(path, "bad-package")

    def test_a_compressed_tar(self):
        plain = self.build()
        packed = plain.with_name("x.bluapp")
        packed.write_bytes(gzip.compress(plain.read_bytes()))
        packed.replace(plain)
        self.refused(plain, "bad-package")

    def test_members_out_of_order(self):
        self.refused(self.build(members=lambda p: [p[1], p[0]] + p[2:]), "bad-package")

    def test_a_short_signature(self):
        self.refused(self.build(members=lambda p: [p[0], ("manifest.sig", p[1][1][:63])] + p[2:]), "bad-package")

    def test_a_manifest_over_64_kib(self):
        self.refused(self.build(changes={"padding": "x" * (64 * 1024)}), "bad-package")

    def test_a_manifest_that_is_not_json(self):
        key = self.key
        def junk(parts):
            head = b"{not json"
            return [("manifest.json", head), ("manifest.sig", key.sign(head))] + parts[2:]
        self.refused(self.build(members=junk), "bad-package")

    def test_an_extra_member(self):
        self.refused(self.build(members=lambda p: p + [("extra", b"x")]), "bad-package")

    def test_a_missing_member(self):
        self.refused(self.build(members=lambda p: p[:3]), "bad-package")

    def test_app_tar_not_as_signed(self):
        def swap(parts):
            data = bytearray(parts[3][1])
            data[600] ^= 1
            return parts[:3] + [("app.tar", bytes(data))]
        self.refused(self.build(members=swap), "bad-package")

    def test_a_member_of_another_size(self):
        self.refused(self.build(members=lambda p: p[:3] + [("app.tar", p[3][1] + b"\0" * 512)]), "bad-package")

    def test_files_in_another_order(self):
        path = self.build()
        package = pkg.check_file(path, self.keys)
        files = list(reversed(package.manifest["files"]))
        self.refused(self.build(changes={"files": files}), "bad-package")

    def test_a_file_over_1_gib(self):
        path = self.build()
        with open(path, "r+b") as handle:
            handle.truncate(pkg.FILE_MOST + 1)
        self.refused(path, "bad-package")


class Fields(Base):
    def test_kind_and_format(self):
        self.refused(self.build(changes={"kind": "agent"}), "bad-package")
        self.refused(self.build(changes={"format": 2}), "bad-package")
        self.refused(self.build(changes={"format": True}), "bad-package")

    def test_the_file_name_repeats_id_and_version(self):
        self.refused(self.build(file_name=f"{APP_ID}-1.0.1.bluapp"), "wrong-package")
        self.refused(self.build(file_name="sample.bluapp"), "wrong-package")

    def test_id_and_version_forms(self):
        for app_id in ("com.example", "Com.example.sample", "com.example.sample_x", "a." + "b" * 61 + ".c"):
            self.refused(self.build(app_id=app_id), "bad-package")
        pkg.check_file(self.build(app_id="a." + "b" * 60 + ".c"), self.keys)                  # 64: the most
        for version in ("1.0", "1.0.0.0", "01.0.0", "100000.0.0", "1.0.0-beta"):
            self.refused(self.build(version=version), "bad-package")

    def test_names_in_both_languages_within_their_length(self):
        self.refused(self.build(changes={"name": {"bn": DELETE}}), "bad-package")
        self.refused(self.build(changes={"summary": {"en": ""}}), "bad-package")
        self.refused(self.build(changes={"name": {"en": "x" * 41}}), "bad-package")
        self.refused(self.build(changes={"changes": {"bn": "ক" * 2001}}), "bad-package")
        pkg.check_file(self.build(changes={"name": {"bn": "ক" * 40}}), self.keys)

    def test_only_en_and_bn(self):
        self.refused(self.build(changes={"name": {"ar": "x"}}), "bad-package")      # as bluaos.appkg refuses it

    def test_publisher(self):
        self.refused(self.build(changes={"publisher": {"id": "OceanBlu"}}), "bad-package")
        self.refused(self.build(changes={"publisher": {"name": ""}}), "bad-package")

    def test_bluaos(self):
        self.refused(self.build(changes={"bluaos": {"min_blu": DELETE}}), "bad-package")
        self.refused(self.build(changes={"bluaos": {"generation": "1"}}), "bad-package")
        self.refused(self.build(changes={"bluaos": {"needs_blu": 1}}), "bad-package")
        self.refused(self.build(changes={"bluaos": {"needs_blu": False, "min_blu": 6}}), "bad-package")

    def test_entry(self):
        self.refused(self.build(changes={"entry": {"run": "/bin/sample"}}), "bad-package")
        self.refused(self.build(changes={"entry": {"run": "bin/missing"}}), "bad-package")
        self.refused(self.build(changes={"entry": {"run": "lib/README"}}), "bad-package")   # not executable
        self.refused(self.build(changes={"entry": {"args": "--x"}}), "bad-package")

    def test_access(self):
        self.refused(self.build(changes={"access": ["files.read:Secrets"]}), "access-unknown")
        self.refused(self.build(changes={"access": ["vault"]}), "access-unknown")
        self.refused(self.build(changes={"access": "notices"}), "bad-package")
        every = sorted(pkg.ACCESS)
        pkg.check_file(self.build(changes={"access": every}), self.keys)

    def test_installed_size_is_the_files_total(self):
        self.refused(self.build(changes={"installed_size": 1}), "bad-package")

    def test_made_carries_its_offset(self):
        self.refused(self.build(changes={"made": "2026-11-04T18:00:00"}), "bad-package")
        self.refused(self.build(changes={"made": "yesterday"}), "bad-package")

    def test_test_is_a_boolean(self):
        self.refused(self.build(changes={"test": "yes"}), "test-mismatch")


class Icon(Base):
    def test_icon_is_256_square(self):
        self.refused(self.build(icon=png(128, 128)), "bad-package")

    def test_icon_at_most_256_kib(self):
        self.refused(self.build(icon=png(pad=256 * 1024)), "bad-package")

    def test_icon_is_a_png(self):
        self.refused(self.build(icon=b"GIF89a" + b"\0" * 100), "bad-package")


class AppTar(Base):
    def unsafe(self, *extra, installed=None):
        app = DEFAULT_APP + extra
        size = sum(len(f["data"]) for f in app if f["data"] is not None and f["kind"] is None)
        self.refused(self.build(app=app, changes={"installed_size": installed or size}), "unsafe-files")

    def test_links_devices_and_fifos(self):
        self.unsafe(app_file("bin/link", kind=tarfile.SYMTYPE, linkname="/etc/passwd"))
        self.unsafe(app_file("bin/hard", kind=tarfile.LNKTYPE, linkname="bin/sample"))
        self.unsafe(app_file("bin/fifo", kind=tarfile.FIFOTYPE))
        self.unsafe(app_file("bin/dev", kind=tarfile.CHRTYPE))

    def test_paths(self):
        self.unsafe(app_file("/etc/x", b"x"))
        self.unsafe(app_file("../x", b"x"))
        self.unsafe(app_file("lib/../../x", b"x"))
        self.unsafe(app_file("lib/" + "a" * 252, b"x"))         # 256 bytes
        self.unsafe(app_file("lib/README", b"again"))           # twice
        self.unsafe(app_file("lib\\x", b"x"))                   # a backslash, as bluaos.appkg refuses it

    def test_modes(self):
        self.unsafe(app_file("lib/x", b"x", 0o777))
        self.unsafe(app_file("lib/x", b"x", 0o4755))
        self.unsafe(app_file("lib/x", b"x", 0o2755))
        self.unsafe(app_file("lib/x", b"x", 0o600))
        self.unsafe(app_file("share", None, 0o700))

    def test_a_path_of_255_bytes_is_fine(self):
        name = "lib/" + "a" * 251
        app = DEFAULT_APP + (app_file(name, b"x"),)
        size = sum(len(f["data"]) for f in app if f["data"] is not None)
        pkg.check_file(self.build(app=app, changes={"installed_size": size}), self.keys)

    def test_app_tar_that_is_not_a_tar(self):
        junk = b"\x1f\x8b" + b"\0" * 1022
        def swap(parts):
            return parts[:3] + [("app.tar", junk)]
        self.refused(self.build(members=swap, changes={
            "files": [{"name": "icon.png", "sha256": hashlib.sha256(png()).hexdigest(), "size": len(png())},
                      {"name": "app.tar", "sha256": hashlib.sha256(junk).hexdigest(), "size": len(junk)}]}),
            "bad-package")


class Keys(unittest.TestCase):
    def test_pem_openssh_and_base64_give_one_key_id(self):
        import base64
        key = TestKey()
        for data in (key.pem, key.ssh, base64.b64encode(key.raw)):
            raw = pkg.parse_public_key(data)
            self.assertEqual(raw, key.raw)
        self.assertEqual(pkg.key_id(key.raw), hashlib.sha256(key.raw).hexdigest()[:16])

    def test_release_keys_and_test_keys_and_bad_files(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "broken.pub").write_text("hello")
            key, release, misplaced = TestKey(), TestKey(), TestKey()
            key.save_public(folder)
            key.save_public(folder, test=False, name="copy.pub")
            release.save_public(folder, test=False)
            misplaced.save_public(folder, test=False, name="app-test.pub")
            keys, problems = pkg.load_keys(folder)
            self.assertEqual(len(problems), 3, problems)
            self.assertIn("RELEASE", " ".join(problems))
            self.assertTrue(keys[key.id].test)
            self.assertEqual(keys[key.id].source, f"test/{key.id}.pub")
            self.assertFalse(keys[release.id].test)
            self.assertFalse(keys[misplaced.id].test)

    def test_version_order_is_part_by_part(self):
        self.assertGreater(pkg.version_tuple("1.10.0"), pkg.version_tuple("1.9.99"))
        self.assertGreater(pkg.version_tuple("2.0.0"), pkg.version_tuple("1.99999.99999"))


if __name__ == "__main__":
    unittest.main()
