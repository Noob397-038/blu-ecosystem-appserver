# Blu app server

**The catalogue server behind Blu AOS's App Library: a small, dependency-light HTTP service that lists only packages that pass every signature and format check.**

- Python standard library plus `python3-cryptography` for Ed25519
- Answers **only computers on a local network** (everyone else gets `403 not-local`)
- Lists a package only if it passes every check of the package contract, and logs why a failure failed
- Runs as a hardened systemd service (no new privileges, read-only system, private tmp and devices)

Tests: `python3 -m unittest discover tests`. Four tests that bind IPv6 sockets need a machine with IPv6.

**Status.** In active development, internal builds only. Source is published here for viewing. &copy; 2026 OceanBlu Technologies & Ventures Ltd. All rights reserved, see [NOTICE.md](NOTICE.md). I led the build of Blu AOS at OceanBlu.

Serves the apps from [blu-ecosystem-apps](https://github.com/Noob397-038/blu-ecosystem-apps) to [blu_AOS](https://github.com/Noob397-038/blu_AOS). Part of the [Blu AOS showcase](https://github.com/Noob397-038/blu-aos-showcase).

---

## Engineering reference: Blu App Server

The app server Blu AOS's App Library talks to: **contract 1.0**, `CATALOGUE-API.md` and `APP-PACKAGE.md` in
blu_AOS's `docs/contract/` (Builder 2 writes the contract; this repository only follows it).

- "Blu App Server", api 1, base `/catalogue/v1`, port **8480**, plain HTTP, IPv4 and IPv6.
- Answers only computers on a local network: 10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7, fe80::/10
  (the contract's), Tailscale's 100.64.0.0/10, and this computer. Everyone else gets 403 `not-local`.
- Lists only packages that pass every check of APP-PACKAGE.md; a failure is logged with why, once.
- Python 3 standard library, plus `python3-cryptography` for Ed25519 (as Blu AOS's own `updatepkg.py` uses).

Runs on **the app server machine**, reached as `http://appserver.local:8480` (its IP address changes).

## Install / update (with sudo)

```sh
cd ~/blu-appserver && git pull
sudo BLU_APPSERVER_OWNER=youruser deploy/install.sh
```

It copies the code to `/opt/blu-appserver`, makes `/srv/blu-apps/{packages,keys,keys/test}` (owned by the builder account), opens 8480 in
ufw for local networks only, and installs, enables and restarts `blu-appserver.service` (starts by itself at boot).
Run it again after every `git pull`. The server's name, shown in Blu AOS's Settings › Apps, is `--name` in
`deploy/blu-appserver.service` ("OceanBlu office").

Logs: `journalctl -u blu-appserver -f` (warnings and errors only: `journalctl -u blu-appserver -p warning`).

## The folder

```
/srv/blu-apps/
  packages/        <id>-<version>.bluapp files
  keys/            trusted RELEASE app public keys, <key id>.pub (PEM, as Blu AOS keeps keys)
  keys/test/       trusted TEST app public keys, <key id>.pub
  withdrawn.json   optional: {"com.oceanblu.docs": ["1.0.0"]}
  categories.json  optional: {"com.oceanblu.docs": "documents"}
  published.json   written by the server (see below); do not edit unless told how in its log line
```

- **Adding a package** (Builder 1): copy it in so that it appears whole, e.g.
  `rsync -t docs.bluapp builder@appserver.local:/srv/blu-apps/packages/com.oceanblu.docs-1.0.0.bluapp`
  (rsync writes to a hidden temporary name and renames). A plain `scp` works too: the server checks a file only
  once it has been still for 3 seconds, and checks it again if it changes. The list follows within a few seconds.
- **Removing one**: delete the file. **Withdrawing** one (Blu AOS gets 410 and shows installed copies as
  withdrawn): add its version to `withdrawn.json`. It then leaves `/apps` and `/apps/{id}` and its icon and
  package answer 410, whether or not the file is still there.
- **Keys**: laid out as Blu AOS's own `bluaos/data/app-keys/`: release keys in `keys/`, TEST keys in `keys/test/`,
  each named by its key id (`python3 -m bluaos.appkg keyid FILE`: the first 16 hex characters of the SHA-256 of the
  32 raw bytes). So `bluaos.appkg check --keys /srv/blu-apps/keys` and the probe trust exactly what the server does.
  A test key's packages must say `"test": true`, and a release key's must not (`test-mismatch`); a package's
  `signer` must be one of the keys. A key in `keys/` whose name says "test" is logged as probably misplaced.
- **Categories**: the manifest has no category; the server gives each app the one in `categories.json`
  (`documents`, `communication`, `meetings`, `finance`, `operations`, `tools`), or `tools` with a warning.
- **One version, one set of bytes**: the contract says a version, once published, is never published again with
  different bytes. `published.json` records the SHA-256 each id and version was first listed with, and a different
  file for that version is not listed (`republished`). Give it a new version instead.

## Checking a package by hand

```sh
python3 -m blu_appserver check FILE.bluapp … --keys /srv/blu-apps/keys
```

says for each file whether it would be listed, or the refusal code and why.

## What is checked, in order (APP-PACKAGE.md, "How Blu AOS installs an app")

1. at most 1 GiB; an uncompressed tar whose first two members are `manifest.json` (≤ 64 KiB, JSON) and a 64-byte
   `manifest.sig` (`bad-package`);
2. the signature is good for the trusted app key named by `signer` (`untrusted-signer`, `signature-invalid`), and
   `test` says what that key is (`test-mismatch`, this server's own code);
3. `kind` is `app`, `format` is 1 (`bad-package`);
4. `id` and `version` are valid and are the file's name (`bad-package`, `wrong-package`);
5. every field rule: both languages and their lengths, `publisher`, `bluaos`, `entry`, `installed_size`, `test`,
   `made` with its offset (`bad-package`); every access known (`access-unknown`);
6. the other members are exactly `icon.png` then `app.tar`, each the size and SHA-256 in `files`; the icon a
   256 × 256 PNG of at most 256 KiB (`bad-package`);
7. app.tar: regular files and folders only, relative paths without `..`, none over 255 bytes, modes 0644/0755
   (folders 0755), no path twice (`unsafe-files`); `entry.run` an executable file in it, and `installed_size` its
   files' total (`bad-package`).

## Tests

```sh
python3 -m unittest discover -s tests -t .
```

Sample packages are signed with a throwaway key made in memory, never written anywhere (`tests/sample.py`;
`python3 -m tests.sample FOLDER` makes one to try a running server with).

`tests/test_blu_aos.py` runs Blu AOS's own checker (`bluaos.appkg`, from a blu_AOS clone at
~/blu_AOS or `$BLUAOS_LAYER`) on the same packages: whatever the server lists, Blu AOS takes.

Against Blu AOS's own client, from a blu_AOS clone: `python3 -m bluaos.appcatalogue probe http://appserver.local:8480`.
