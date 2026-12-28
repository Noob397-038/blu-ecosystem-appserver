#!/bin/sh
# Install (or update) the Blu App Server on this computer as a systemd service that starts by itself.
#
#   sudo ~/blu-appserver/deploy/install.sh
#
# Run it again after a `git pull` to put the new code in place and restart the service. It:
#   1. makes sure python3-cryptography is there (Ed25519; the standard library has none);
#   2. copies the server's code to /opt/blu-appserver (root's, so the running service never changes under it);
#   3. makes /srv/blu-apps/packages, keys and keys/test, owned by the service's user (BLU_APPSERVER_OWNER, default blu);
#   4. lets port 8480 in through ufw from local networks only (and Tailscale);
#   5. installs, enables and (re)starts blu-appserver.service, and asks it for /server.
set -eu

OWNER=${BLU_APPSERVER_OWNER:-blu}
CODE=/opt/blu-appserver
ROOT=/srv/blu-apps
UNIT=/etc/systemd/system/blu-appserver.service
PORT=8480
HERE=$(cd "$(dirname "$0")/.." && pwd)

if [ "$(id -u)" -ne 0 ]; then
    echo "Run it with sudo: sudo $0" >&2
    exit 1
fi
if ! id "$OWNER" >/dev/null 2>&1; then
    echo "No user $OWNER on this computer." >&2
    exit 1
fi

echo "== 1. python3-cryptography"
if ! dpkg -s python3-cryptography >/dev/null 2>&1; then
    apt-get update -q
    apt-get install -y -q python3-cryptography
fi
python3 -c "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey" \
    && echo "   there"

echo "== 2. the code, in $CODE"
install -d -m 0755 -o root -g root "$CODE" "$CODE/blu_appserver"
rm -f "$CODE"/blu_appserver/*.py
install -m 0644 -o root -g root "$HERE"/blu_appserver/*.py "$CODE/blu_appserver/"
rm -rf "$CODE/blu_appserver/__pycache__"
runuser -u "$OWNER" -- git -C "$HERE" log -1 --format='   from commit %h (%cd)' --date=short 2>/dev/null || true

echo "== 3. the folders, in $ROOT"
install -d -m 0755 -o "$OWNER" -g "$OWNER" "$ROOT" "$ROOT/packages" "$ROOT/keys" "$ROOT/keys/test"
chown "$OWNER:$OWNER" "$ROOT" "$ROOT/packages" "$ROOT/keys" "$ROOT/keys/test"
ls -ld "$ROOT" "$ROOT/packages" "$ROOT/keys" "$ROOT/keys/test" | sed 's/^/   /'

echo "== 4. the firewall"
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 fc00::/7 fe80::/10; do
        ufw allow proto tcp from "$net" to any port "$PORT" comment "blu-appserver" | sed 's/^/   /'
    done
else
    echo "   ufw is not active: nothing to open (the server itself answers only local networks)"
fi

echo "== 5. the service"
sed "s/^User=.*/User=$OWNER/; s/^Group=.*/Group=$OWNER/" "$HERE/deploy/blu-appserver.service" > "$UNIT"
chmod 0644 "$UNIT"
systemctl daemon-reload
systemctl enable blu-appserver.service
systemctl restart blu-appserver.service
sleep 2
systemctl --no-pager --lines=0 status blu-appserver.service | sed 's/^/   /' || true
if command -v curl >/dev/null 2>&1; then
    echo "   /server says: $(curl -s -m 5 http://127.0.0.1:$PORT/catalogue/v1/server || echo 'nothing (see: journalctl -u blu-appserver)')"
fi
echo
echo "Done. Its log: journalctl -u blu-appserver -f"
