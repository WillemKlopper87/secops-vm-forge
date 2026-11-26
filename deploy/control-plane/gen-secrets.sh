#!/bin/sh
# Generate the control plane's shared secrets once, into a root-owned file
# that only the forge service group can read. Existing values are kept, so
# running it again is safe; it never prints a secret.
#
#   sudo deploy/control-plane/gen-secrets.sh            # writes /etc/forge/secrets.env
#   OUT=./secrets.env deploy/control-plane/gen-secrets.sh  # elsewhere (tests)
#
# FORGE_CALLBACK_KEY  HMAC key for VM callback tokens (forge-api + forge-worker)
# FORGE_SESSION_KEY   signs portal session cookies (forge-api)
# POSTGRES_PASSWORD   database password (compose.yaml)
# FORGE_DATABASE_URL  the same password as a connection URL (both services)
set -eu

OUT="${OUT:-/etc/forge/secrets.env}"
GROUP="${FORGE_GROUP:-forge}"

command -v openssl >/dev/null 2>&1 || { echo "error: openssl is required" >&2; exit 1; }
mkdir -p "$(dirname "$OUT")"
umask 077
[ -f "$OUT" ] || : >"$OUT"

have() { grep -q "^$1=." "$OUT"; }
add() {
  if have "$1"; then
    echo "kept $1"
  else
    printf '%s=%s\n' "$1" "$2" >>"$OUT"
    echo "generated $1"
  fi
}

add FORGE_CALLBACK_KEY "$(openssl rand -hex 32)"
add FORGE_SESSION_KEY "$(openssl rand -hex 32)"
add POSTGRES_PASSWORD "$(openssl rand -hex 24)"
pw=$(sed -n 's/^POSTGRES_PASSWORD=//p' "$OUT" | tail -1)
# Not a secret: the forge group's ID, so the Temporal container can read its keys.
gid=$(getent group "$GROUP" 2>/dev/null | cut -d: -f3 || true)
if [ -n "$gid" ]; then
  add FORGE_GID "$gid"
fi
add FORGE_DATABASE_URL "postgres://forge:${pw}@127.0.0.1:5432/forge?sslmode=disable"

# Root owns it; the service group may read it (systemd reads it as root anyway).
if [ "$(id -u)" = 0 ] && getent group "$GROUP" >/dev/null 2>&1; then
  chown "root:$GROUP" "$OUT"
  chmod 0640 "$OUT"
else
  chmod 0600 "$OUT"
fi
echo "secrets in $OUT"
