#!/bin/sh
# Private CA and certificates for mutual TLS between Temporal and Forge.
# Temporal has no other authentication: without this, any process on the
# host that can reach port 7233 could approve requests or release
# quarantined VMs by signalling workflows.
#
#   sudo deploy/control-plane/gen-temporal-certs.sh          # /etc/forge/temporal-tls
#   DIR=./tls deploy/control-plane/gen-temporal-certs.sh     # elsewhere (tests)
#
# Creates (ECDSA P-256, 2 years; existing files are kept, so re-running is safe):
#   ca.pem / ca.key          the CA (key root-only; move it offline after issuing)
#   server.pem / server.key  Temporal: frontend and internode, names temporal, localhost, 127.0.0.1
#   admin.pem / admin.key    Temporal's own setup and health check
#   forge-api.pem/.key       forge-api client
#   forge-worker.pem/.key    forge-worker client
set -eu

DIR="${DIR:-/etc/forge/temporal-tls}"
DAYS="${DAYS:-730}"
GROUP="${FORGE_GROUP:-forge}"
command -v openssl >/dev/null 2>&1 || { echo "error: openssl is required" >&2; exit 1; }
mkdir -p "$DIR"
umask 077
cd "$DIR"

key() { openssl ecparam -genkey -name prime256v1 -noout -out "$1" 2>/dev/null; }

if [ ! -f ca.pem ]; then
  key ca.key
  openssl req -x509 -new -key ca.key -sha256 -days "$DAYS" -subj "/CN=Forge Temporal CA" \
    -addext "basicConstraints=critical,CA:true,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out ca.pem
  echo "generated CA"
fi

# issue NAME EXTENSIONS: a leaf certificate signed by the CA.
issue() {
  name=$1; ext=$2
  if [ -f "$name.pem" ]; then echo "kept $name"; return; fi
  key "$name.key"
  openssl req -new -key "$name.key" -subj "/CN=$name" -out "$name.csr"
  printf '%s\n' "$ext" >"$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -sha256 -days "$DAYS" \
    -extfile "$name.ext" -out "$name.pem" 2>/dev/null
  rm -f "$name.csr" "$name.ext"
  echo "issued $name"
}

LEAF="basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature"
# The server certificate also authenticates Temporal's internal connections.
issue server "$LEAF
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:temporal,DNS:localhost,IP:127.0.0.1"
for c in admin forge-api forge-worker; do
  issue "$c" "$LEAF
extendedKeyUsage=clientAuth"
done
rm -f ca.srl

# Readable by the forge group (services) and the Temporal container, which
# runs as uid 1000 inside; the CA key stays root-only.
chmod 0644 ./*.pem
chmod 0640 server.key admin.key forge-api.key forge-worker.key
if [ "$(id -u)" = 0 ] && getent group "$GROUP" >/dev/null 2>&1; then
  chown "root:$GROUP" ./*.key ./*.pem
  chown root:root ca.key
fi
chmod 0600 ca.key
echo "certificates in $DIR"
