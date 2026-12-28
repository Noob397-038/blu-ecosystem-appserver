"""The HTTP side, through a real socket: every endpoint and error of CATALOGUE-API.md."""

import hashlib
import http.client
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from blu_appserver import server as srv
from blu_appserver.catalogue import Catalogue
from tests.sample import APP_ID, TestKey, build, png

BASE = "/catalogue/v1"
ENTRY_FIELDS = {"id", "version", "name", "summary", "changes", "category", "publisher", "access", "bluaos", "size",
                "installed_size", "sha256", "signer", "test", "icon", "package", "made"}


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(tempfile.mkdtemp(prefix="blu-appserver-test-"))
        cls.key = TestKey()
        cls.key.save_public(cls.root / "keys")
        packages = cls.root / "packages"
        cls.v1 = build(packages, cls.key, version="1.0.0")
        cls.v2 = build(packages, cls.key, version="1.1.0", changes={"bluaos": {"min_build": 40}})
        build(packages, cls.key, app_id="com.example.gone", version="1.0.0")
        build(packages, cls.key, version="1.2.0", changes={"access": ["vault"]})          # never listed
        (cls.root / "withdrawn.json").write_text(json.dumps({"com.example.gone": ["1.0.0"]}))
        (cls.root / "categories.json").write_text(json.dumps({APP_ID: "documents"}))
        cls.catalogue = Catalogue(cls.root, settle=0)
        with mock.patch("blu_appserver.catalogue.log"):
            cls.catalogue.scan()
        cls.server = srv.AppServer(("::", 0), cls.catalogue, "Test office")
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.log = mock.patch("blu_appserver.server.log")
        cls.log.start()
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.log.stop()
        shutil.rmtree(cls.root, ignore_errors=True)

    def request(self, path, method="GET", headers=None, host="127.0.0.1"):
        connection = http.client.HTTPConnection(host, self.port, timeout=10)
        try:
            connection.request(method, path, headers=headers or {})
            response = connection.getresponse()
            return response, response.read()
        finally:
            connection.close()

    def get_json(self, path, status=200, **kwargs):
        response, body = self.request(path, **kwargs)
        self.assertEqual(response.status, status, body)
        self.assertEqual(response.getheader("Content-Type"), "application/json")
        self.assertEqual(int(response.getheader("Content-Length")), len(body))
        return json.loads(body), response

    def error(self, path, status, code, **kwargs):
        data, response = self.get_json(path, status, **kwargs)
        self.assertEqual(set(data), {"error"})
        self.assertEqual(data["error"]["code"], code)
        self.assertIsInstance(data["error"]["message"], str)
        return response


class Server(ServerTest):
    def test_server(self):
        data, _ = self.get_json(f"{BASE}/server")
        self.assertEqual(set(data), {"api", "product", "name", "version", "time"})
        self.assertEqual((data["api"], data["product"], data["name"]), (1, "Blu App Server", "Test office"))
        self.assertRegex(data["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d$")

    def test_ipv6_too(self):
        data, _ = self.get_json(f"{BASE}/server", host="::1")
        self.assertEqual(data["product"], "Blu App Server")


class Apps(ServerTest):
    def test_the_newest_of_every_app(self):
        data, _ = self.get_json(f"{BASE}/apps")
        self.assertEqual(set(data), {"api", "updated", "apps"})
        self.assertEqual(data["api"], 1)
        self.assertEqual([(a["id"], a["version"]) for a in data["apps"]], [(APP_ID, "1.1.0")])
        entry = data["apps"][0]
        self.assertEqual(set(entry), ENTRY_FIELDS)
        self.assertEqual(entry["category"], "documents")
        self.assertEqual(entry["sha256"], hashlib.sha256(self.v2.read_bytes()).hexdigest())
        self.assertEqual(entry["size"], self.v2.stat().st_size)
        self.assertEqual(entry["name"], {"en": "Sample", "bn": "নমুনা"})

    def test_filtered_by_bluaos(self):
        data, _ = self.get_json(f"{BASE}/apps?bluaos=1.2.30.6")
        self.assertEqual([(a["id"], a["version"]) for a in data["apps"]], [(APP_ID, "1.0.0")])
        data, _ = self.get_json(f"{BASE}/apps?bluaos=1.1.45.0")
        self.assertEqual(data["apps"], [])
        data, _ = self.get_json(f"{BASE}/apps?bluaos=1.2.41.7&other=ignored")
        self.assertEqual([a["version"] for a in data["apps"]], ["1.1.0"])

    def test_a_malformed_query(self):
        for query in ("bluaos=1.2.3", "bluaos=", "bluaos=1.2.30.6&bluaos=1.2.30.6", "bluaos=a.b.c.d"):
            self.error(f"{BASE}/apps?{query}", 400, "bad-request")

    def test_one_app(self):
        data, _ = self.get_json(f"{BASE}/apps/{APP_ID}")
        self.assertEqual((data["api"], data["id"]), (1, APP_ID))
        self.assertEqual([v["version"] for v in data["versions"]], ["1.1.0", "1.0.0"])
        self.assertTrue(all(set(v) == ENTRY_FIELDS for v in data["versions"]))

    def test_no_such_app(self):
        self.error(f"{BASE}/apps/com.example.none", 404, "not-found")
        self.error(f"{BASE}/apps/Not_An_Id", 400, "bad-request")

    def test_an_app_all_withdrawn(self):
        self.error(f"{BASE}/apps/com.example.gone", 410, "withdrawn")


class Files(ServerTest):
    def test_icon(self):
        response, body = self.request(f"{BASE}/apps/{APP_ID}/1.0.0/icon.png")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "image/png")
        self.assertEqual(body, png())
        listed, _ = self.get_json(f"{BASE}/apps/{APP_ID}")
        self.assertEqual(hashlib.sha256(body).hexdigest(), listed["versions"][1]["icon"]["sha256"])

    def test_package(self):
        response, body = self.request(f"{BASE}/apps/{APP_ID}/1.0.0/package")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "application/vnd.oceanblu.bluapp")
        self.assertEqual(int(response.getheader("Content-Length")), self.v1.stat().st_size)
        self.assertEqual(response.getheader("Accept-Ranges"), "bytes")
        self.assertEqual(body, self.v1.read_bytes())

    def test_head(self):
        response, body = self.request(f"{BASE}/apps/{APP_ID}/1.0.0/package", method="HEAD")
        self.assertEqual(response.status, 200)
        self.assertEqual(int(response.getheader("Content-Length")), self.v1.stat().st_size)
        self.assertEqual(body, b"")

    def test_ranges(self):
        whole = self.v1.read_bytes()
        size = len(whole)
        for header, first, last in (("bytes=10-19", 10, 19), ("bytes=1000-", 1000, size - 1),
                                    ("bytes=-100", size - 100, size - 1), ("bytes=0-99999999", 0, size - 1)):
            response, body = self.request(f"{BASE}/apps/{APP_ID}/1.0.0/package", headers={"Range": header})
            self.assertEqual(response.status, 206, header)
            self.assertEqual(response.getheader("Content-Range"), f"bytes {first}-{last}/{size}")
            self.assertEqual(int(response.getheader("Content-Length")), last - first + 1)
            self.assertEqual(body, whole[first:last + 1])

    def test_a_resumed_download_is_the_whole_file(self):
        whole = self.v1.read_bytes()
        _, head = self.request(f"{BASE}/apps/{APP_ID}/1.0.0/package", headers={"Range": "bytes=0-4999"})
        _, tail = self.request(f"{BASE}/apps/{APP_ID}/1.0.0/package", headers={"Range": f"bytes={len(head)}-"})
        self.assertEqual(head + tail, whole)

    def test_ranges_past_the_end_and_ones_not_understood(self):
        size = self.v1.stat().st_size
        response = self.error(f"{BASE}/apps/{APP_ID}/1.0.0/package", 416, "bad-request",
                              headers={"Range": f"bytes={size}-"})
        self.assertEqual(response.getheader("Content-Range"), f"bytes */{size}")
        for header in ("bytes=0-1,5-6", "items=0-1", "bytes=x-y", "bytes=9-3"):
            response, body = self.request(f"{BASE}/apps/{APP_ID}/1.0.0/package", headers={"Range": header})
            self.assertEqual(response.status, 200, header)
            self.assertEqual(len(body), size)

    def test_if_range(self):
        sha = hashlib.sha256(self.v1.read_bytes()).hexdigest()
        path = f"{BASE}/apps/{APP_ID}/1.0.0/package"
        response, _ = self.request(path, headers={"Range": "bytes=0-9", "If-Range": f'"{sha}"'})
        self.assertEqual(response.status, 206)
        response, _ = self.request(path, headers={"Range": "bytes=0-9", "If-Range": '"another"'})
        self.assertEqual(response.status, 200)

    def test_withdrawn(self):
        self.error(f"{BASE}/apps/com.example.gone/1.0.0/package", 410, "withdrawn")
        self.error(f"{BASE}/apps/com.example.gone/1.0.0/icon.png", 410, "withdrawn")

    def test_not_found_and_malformed(self):
        self.error(f"{BASE}/apps/{APP_ID}/9.9.9/package", 404, "not-found")
        self.error(f"{BASE}/apps/{APP_ID}/1.2.0/package", 404, "not-found")         # failed its check
        self.error(f"{BASE}/apps/{APP_ID}/1.0/package", 400, "bad-request")
        self.error(f"{BASE}/apps/{APP_ID}/1.0.0/other", 404, "not-found")
        self.error(f"{BASE}/apps/{APP_ID}/1.0.0", 404, "not-found")
        self.error(f"{BASE}/nothing", 404, "not-found")
        self.error("/", 404, "not-found")
        self.error("/catalogue/v2/server", 404, "not-found")


class Refusals(ServerTest):
    def test_not_local(self):
        with mock.patch("blu_appserver.server.is_local", return_value=False):
            self.error(f"{BASE}/server", 403, "not-local")
            self.error(f"{BASE}/apps/{APP_ID}/1.0.0/package", 403, "not-local")

    def test_busy(self):
        slots = self.server.slots
        self.server.slots = threading.BoundedSemaphore(1)
        self.server.slots.acquire()
        try:
            response = self.error(f"{BASE}/apps", 503, "busy")
            self.assertEqual(response.getheader("Retry-After"), "5")
        finally:
            self.server.slots = slots

    def test_busy_while_the_first_scan_runs(self):
        snapshot = self.catalogue.snapshot
        self.catalogue.snapshot = type(snapshot)()
        try:
            response = self.error(f"{BASE}/apps", 503, "busy")
            self.assertTrue(response.getheader("Retry-After"))
            self.get_json(f"{BASE}/server")
        finally:
            self.catalogue.snapshot = snapshot

    def test_only_get_and_head(self):
        for method in ("POST", "PUT", "DELETE"):
            self.error(f"{BASE}/apps", 400, "bad-request", method=method)

    def test_a_package_changed_since_its_check_is_not_served(self):
        st = self.v1.stat()
        os.utime(self.v1, ns=(st.st_atime_ns, st.st_mtime_ns + 1))
        try:
            response = self.error(f"{BASE}/apps/{APP_ID}/1.0.0/package", 503, "busy")
            self.assertEqual(response.getheader("Retry-After"), "10")
        finally:
            os.utime(self.v1, ns=(st.st_atime_ns, st.st_mtime_ns))
            with mock.patch("blu_appserver.catalogue.log"):
                self.catalogue.scan()

    def test_an_unknown_method_is_answered_in_json(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(b"BREW /catalogue/v1/apps HTTP/1.1\r\nHost: x\r\n\r\n")
            answer = b""
            while chunk := sock.recv(4096):
                answer += chunk
        head, _, body = answer.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 400"), head)
        self.assertEqual(json.loads(body)["error"]["code"], "bad-request")


class Local(unittest.TestCase):
    def test_local_networks(self):
        for address in ("192.168.1.30", "10.1.2.3", "172.16.0.1", "172.31.255.255", "169.254.1.1",
                        "100.64.9.10", "100.64.0.1", "100.127.255.255", "127.0.0.1", "::1",
                        "fe80::1234:5ff:fe67:89ab%wlan0", "fd7a:115c:a1e0::1:2", "::ffff:192.168.0.5"):
            self.assertTrue(srv.is_local(address), address)

    def test_other_networks(self):
        for address in ("8.8.8.8", "172.32.0.1", "100.128.0.1", "100.63.255.255", "11.0.0.1", "2001:db8::1",
                        "::ffff:8.8.8.8", "not an address", ""):
            self.assertFalse(srv.is_local(address), address)


class RangeParsing(unittest.TestCase):
    def test_parse_range(self):
        self.assertEqual(srv.parse_range("bytes=0-0", 10), (0, 0))
        self.assertEqual(srv.parse_range("bytes=5-", 10), (5, 9))
        self.assertEqual(srv.parse_range("bytes=-3", 10), (7, 9))
        self.assertEqual(srv.parse_range("bytes=-30", 10), (0, 9))
        self.assertIsNone(srv.parse_range("", 10))
        with self.assertRaises(srv.Answer):
            srv.parse_range("bytes=-0", 10)
        with self.assertRaises(srv.Answer):
            srv.parse_range("bytes=10-", 10)


class Polling(unittest.TestCase):
    """The catalogue's own thread sees a package copied in while the server runs."""

    def test_a_package_copied_in_is_listed(self):
        root = Path(tempfile.mkdtemp(prefix="blu-appserver-test-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        key = TestKey()
        key.save_public(root / "keys")
        (root / "packages").mkdir()
        catalogue = Catalogue(root, poll=0.05, settle=0.2)
        with mock.patch("blu_appserver.catalogue.log"):
            catalogue.start()
            try:
                build(root / "packages", key)
                deadline = time.monotonic() + 10
                while not catalogue.snapshot.entries and time.monotonic() < deadline:
                    time.sleep(0.05)
            finally:
                catalogue.stop()
        self.assertEqual(list(catalogue.snapshot.entries), [(APP_ID, "1.0.0")])


if __name__ == "__main__":
    unittest.main()
