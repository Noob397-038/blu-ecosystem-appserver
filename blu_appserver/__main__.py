"""python3 -m blu_appserver serve [--root /srv/blu-apps] [--port 8480] [--name "OceanBlu office"]
python3 -m blu_appserver check FILE.bluapp … [--keys /srv/blu-apps/keys]

`serve` runs the server (systemd runs it so: deploy/blu-appserver.service). `check` checks packages the way the
server does before listing them, and says for each whether it would be listed, or why not.
"""

import argparse
import logging
import os
import signal
import sys
from pathlib import Path

from . import PRODUCT, VERSION
from . import package as pkg
from .catalogue import Catalogue
from .server import PORT, AppServer

ROOT = Path("/srv/blu-apps")
log = logging.getLogger("blu-appserver")


class JournalFormatter(logging.Formatter):
    """Under systemd, each line starts <N> (sd-daemon(3)), so the journal keeps its priority (journalctl -p)."""
    PRIORITY = {logging.DEBUG: 7, logging.INFO: 6, logging.WARNING: 4, logging.ERROR: 3, logging.CRITICAL: 2}

    def format(self, record):
        return f"<{self.PRIORITY.get(record.levelno, 6)}>{super().format(record)}"


def setup_logging(verbose: bool = False) -> None:
    handler = logging.StreamHandler(sys.stderr)
    if os.environ.get("JOURNAL_STREAM"):
        handler.setFormatter(JournalFormatter("%(message)s"))
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.DEBUG if verbose else logging.INFO)


def serve(args) -> int:
    catalogue = Catalogue(args.root, poll=args.poll, settle=args.settle)
    server = AppServer((args.bind, args.port), catalogue, args.name, busy_limit=args.busy)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    log.info("%s %s: %s on port %d, serving %s", PRODUCT, VERSION, args.name, args.port, args.root)
    catalogue.start()
    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        log.info("stopping")
        server.server_close()
        catalogue.stop()
    return 0


def check(args) -> int:
    keys, problems = pkg.load_keys(args.keys)
    for problem in problems:
        print(f"key {problem}", file=sys.stderr)
    failed = 0
    for path in args.files:
        try:
            package = pkg.check_file(path, keys)
        except pkg.Refused as refused:
            failed += 1
            print(f"{path}: NOT LISTED: {refused}")
            continue
        print(f"{path}: good: {package.id} {package.version}, {package.size} bytes, sha256 {package.sha256}, "
              f"signed by {package.key.id} ({package.key.source}{', TEST' if package.key.test else ''})")
    return 1 if failed else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m blu_appserver", description=f"{PRODUCT} {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("serve", help="serve the catalogue")
    run.add_argument("--root", type=Path, default=ROOT, help="the folder with packages/ and keys/ (%(default)s)")
    run.add_argument("--bind", default="::", help="the address to listen on (%(default)s: every address, v4 and v6)")
    run.add_argument("--port", type=int, default=PORT, help="(%(default)s)")
    run.add_argument("--name", default="OceanBlu office", help="the name Blu AOS shows (%(default)s)")
    run.add_argument("--poll", type=float, default=2.0, help="seconds between looks at the folder (%(default)s)")
    run.add_argument("--settle", type=float, default=3.0,
                     help="seconds a new file must be still before it is checked (%(default)s)")
    run.add_argument("--busy", type=int, default=16, help="requests at once before 503 busy (%(default)s)")
    run.add_argument("-v", "--verbose", action="store_true")
    test = commands.add_parser("check", help="check packages as the server does")
    test.add_argument("files", nargs="+", type=Path)
    test.add_argument("--keys", type=Path, default=ROOT / "keys", help="the trusted app keys (%(default)s)")
    args = parser.parse_args(argv)
    if args.command == "serve":
        setup_logging(args.verbose)
        return serve(args)
    return check(args)


if __name__ == "__main__":
    sys.exit(main())
