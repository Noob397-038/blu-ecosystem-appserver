"""The HTTP side: CATALOGUE-API.md (contract 1.0), exactly.

    GET /catalogue/v1/server                                the server's name and api
    GET /catalogue/v1/apps[?bluaos=A.B.C.D]                 the newest version of every app (that A.B.C.D can run)
    GET /catalogue/v1/apps/{id}                             every version of one app, newest first
    GET /catalogue/v1/apps/{id}/{version}/icon.png          the package's own icon.png
    GET /catalogue/v1/apps/{id}/{version}/package           the .bluapp, with Content-Length; Range answered 206

HEAD is answered for each, too. Plain HTTP, answering only computers on a local network (the ranges of
CATALOGUE-API.md, Tailscale's 100.64.0.0/10, and this computer itself); every other gets 403 `not-local`. Errors are
`{"error": {"code": …, "message": …}}` with the table's status: 400 bad-request, 403 not-local, 404 not-found,
410 withdrawn, 503 busy (with Retry-After).
"""

import ipaddress
import json
import logging
import os
import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from . import API, PRODUCT, VERSION
from . import package as pkg
from .catalogue import Catalogue, bluaos_tuple, now_iso

log = logging.getLogger("blu-appserver")

BASE = "/catalogue/v1"
PORT = 8480
BLUAPP_TYPE = "application/vnd.oceanblu.bluapp"
ANSWER_MOST = 1 << 20                     # Blu AOS takes no JSON answer over 1 MiB (`bad-answer`)
RETRY_BUSY = 5
RETRY_CHANGED = 10

LOCAL_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",   # CATALOGUE-API.md
    "fc00::/7", "fe80::/10",                                             # CATALOGUE-API.md (Tailscale's fd7a:… too)
    "100.64.0.0/10",                                                     # Tailscale
    "127.0.0.0/8", "::1/128",                                            # this computer
))


def is_local(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip in network for network in LOCAL_NETWORKS)


class Answer(Exception):
    """An error answer: its status, code and message, and any headers to go with it."""

    def __init__(self, status: int, code: str, message: str, headers: dict | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


def bad_request(message: str) -> Answer:
    return Answer(400, "bad-request", message)


def not_found(message: str) -> Answer:
    return Answer(404, "not-found", message)


def parse_range(header: str, size: int) -> tuple[int, int] | None:
    """One byte range of `bytes=a-b`, `bytes=a-` or `bytes=-n`, as (first, last) inclusive; None to send the whole
    file (no range, several ranges, or one that is not understood: RFC 9110 lets a server ignore those). Raises
    Answer(416) when the range starts past the end."""
    if not header:
        return None
    unit, _, spec = header.partition("=")
    if unit.strip().lower() != "bytes" or "," in spec:
        return None
    first_text, dash, last_text = spec.strip().partition("-")
    if not dash or not (first_text.isdigit() or first_text == "") or not (last_text.isdigit() or last_text == ""):
        return None
    if first_text == "":
        if last_text == "" or int(last_text) == 0:
            raise Answer(416, "bad-request", "an empty range", {"Content-Range": f"bytes */{size}"})
        return max(0, size - int(last_text)), size - 1
    first = int(first_text)
    last = size - 1 if last_text == "" else min(int(last_text), size - 1)
    if last_text and int(last_text) < first:
        return None
    if first >= size:
        raise Answer(416, "bad-request", f"the range starts past the end ({size} bytes)",
                     {"Content-Range": f"bytes */{size}"})
    return first, last


class Handler(BaseHTTPRequestHandler):
    server: "AppServer"
    protocol_version = "HTTP/1.1"
    server_version = f"BluAppServer/{VERSION}"
    sys_version = ""
    timeout = 30                           # a client that sends nothing for 30 s is let go

    # --- answering ----------------------------------------------------------------------------------------------

    def _send(self, status: int, body: bytes, content_type: str, headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, value: dict, status: int = 200, headers: dict | None = None) -> None:
        body = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(body) > ANSWER_MOST:
            log.error("an answer of %d bytes, over the 1 MiB Blu AOS takes: %s", len(body), self.path)
        self._send(status, body, "application/json", headers)

    def _error(self, answer: Answer) -> None:
        headers = dict(answer.headers)
        if answer.status == 503:
            headers.setdefault("Retry-After", str(RETRY_BUSY))
        self._json({"error": {"code": answer.code, "message": answer.message}}, answer.status, headers)

    def send_error(self, code, message=None, explain=None):
        """http.server's own errors (a broken request line, a header too long, an unknown method), in the
        contract's form."""
        self.close_connection = True
        codes = {404: "not-found", 503: "busy"}
        if code == 501:                       # an unknown method: a malformed request, for the contract's table
            code = 400
        try:
            self._error(Answer(code, codes.get(code, "bad-request"), message or "a malformed request"))
        except OSError:
            pass

    def log_message(self, format, *args):
        log.info("%s %s", self.client_address[0], format % args)

    def log_request(self, code="-", size="-"):
        log.info("%s %s %s %s", self.client_address[0], getattr(self, "command", None) or "-",
                 getattr(self, "path", None) or "-", int(code) if str(code).isdigit() else code)

    # --- the methods --------------------------------------------------------------------------------------------

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def _refuse_method(self):
        self.close_connection = True
        self._error(bad_request(f"{self.command} is not answered here; only GET and HEAD"))

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _refuse_method

    def _handle(self) -> None:
        if not is_local(self.client_address[0]):
            self.close_connection = True
            return self._error(Answer(403, "not-local", "This server answers only computers on its local network"))
        if not self.server.slots.acquire(blocking=False):
            return self._error(Answer(503, "busy", "The server is busy; try again shortly"))
        try:
            self._route()
        except Answer as answer:
            self._error(answer)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        finally:
            self.server.slots.release()

    def _route(self) -> None:
        url = urlsplit(self.path)
        path = url.path
        if path != BASE and not path.startswith(BASE + "/"):
            raise not_found(f"Nothing at {path}; the catalogue is at {BASE}")
        parts = path[len(BASE):].split("/")[1:]
        snapshot = self.server.catalogue.snapshot

        if parts == ["server"]:
            return self._json({"api": API, "product": PRODUCT, "name": self.server.name, "version": VERSION,
                               "time": now_iso()})
        if not parts or parts[0] != "apps":
            raise not_found(f"Nothing at {path}")
        if not snapshot.ready:
            raise Answer(503, "busy", "The server is still reading its packages; try again shortly")

        if parts == ["apps"]:
            bluaos = self._bluaos_query(url.query)
            return self._json({"api": API, "updated": snapshot.updated, "apps": snapshot.newest(bluaos)})

        app_id = parts[1]
        if not pkg.valid_id(app_id):
            raise bad_request(f"{app_id!r} is not an app id")
        if len(parts) == 2:
            versions = snapshot.offered(app_id)
            if not versions:
                if snapshot.withdrawn.get(app_id):
                    raise Answer(410, "withdrawn", f"Every version of {app_id} here was withdrawn")
                raise not_found(f"No app {app_id} here")
            return self._json({"api": API, "id": app_id,
                               "versions": [snapshot.entries[(app_id, p.version)] for p in versions]})

        if len(parts) != 4 or parts[3] not in ("icon.png", "package"):
            raise not_found(f"Nothing at {path}")
        version = parts[2]
        if not pkg.valid_version(version):
            raise bad_request(f"{version!r} is not an app version")
        if snapshot.is_withdrawn(app_id, version):
            raise Answer(410, "withdrawn", f"{app_id} {version} was withdrawn")
        package = snapshot.package(app_id, version)
        if package is None:
            raise not_found(f"No app {app_id} {version} here")
        if parts[3] == "icon.png":
            return self._send(200, package.icon, "image/png", {"ETag": f'"{package.icon_sha256}"'})
        return self._package(package)

    def _bluaos_query(self, query: str) -> tuple | None:
        try:
            pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=bool(query))
        except ValueError:
            raise bad_request(f"a malformed query: {query!r}") from None
        values = [value for name, value in pairs if name == "bluaos"]
        if not values:
            return None
        if len(values) > 1:
            raise bad_request("bluaos is given more than once")
        try:
            return bluaos_tuple(values[0])
        except ValueError:
            raise bad_request(f"bluaos={values[0]!r} is not a Blu AOS version A.B.C.D") from None

    def _package(self, package: pkg.Package) -> None:
        try:
            handle = open(package.path, "rb")
        except OSError:
            raise Answer(503, "busy", "The package is being replaced; try again shortly",
                         {"Retry-After": str(RETRY_CHANGED)}) from None
        with handle:
            st = os.fstat(handle.fileno())
            if (st.st_size, st.st_mtime_ns, st.st_ino, st.st_ctime_ns) != package.stat:
                log.warning("%s changed since it was checked; not served until it is checked again", package.path)
                raise Answer(503, "busy", "The package is being checked again; try again shortly",
                             {"Retry-After": str(RETRY_CHANGED)})
            size, etag = package.size, f'"{package.sha256}"'
            if_range = self.headers.get("If-Range")
            wanted = parse_range(self.headers.get("Range", ""), size) if if_range in (None, etag) else None
            headers = {"Accept-Ranges": "bytes", "ETag": etag}
            if wanted is None:
                first, last, status = 0, size - 1, 200
            else:
                (first, last), status = wanted, 206
                headers["Content-Range"] = f"bytes {first}-{last}/{size}"
            count = last - first + 1 if size else 0
            self.send_response(status)
            self.send_header("Content-Type", BLUAPP_TYPE)
            self.send_header("Content-Length", str(count))
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command == "HEAD" or count == 0:
                return
            self.wfile.flush()
            sent = self.connection.sendfile(handle, first, count)
            if sent != count:
                self.close_connection = True
                log.info("%s: %s sent %d of %d bytes", self.client_address[0], package.path.name, sent, count)


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address: tuple[str, int], catalogue: Catalogue, name: str, busy_limit: int = 16):
        host = address[0]
        self.address_family = socket.AF_INET6 if host in ("", "::") or ":" in host else socket.AF_INET
        if host == "":
            address = ("::", address[1])
        self.catalogue = catalogue
        self.name = name
        self.slots = threading.BoundedSemaphore(busy_limit)
        super().__init__(address, Handler)

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)   # IPv4 too, as ::ffff:a.b.c.d
        socketserver.TCPServer.server_bind(self)      # not HTTPServer's: it looks the name up, which can hang
        self.server_name, self.server_port = str(self.server_address[0]), self.server_address[1]
