#!/usr/bin/env bash
# One-step install of the Forge control plane on a fresh Linux VM.
#
#   sudo git clone <repo> /opt/forge
#   sudo /opt/forge/deploy/install.sh --host forge.corp.io --admin-email you@corp.io
#
# It installs what the control plane needs (Docker with compose, Caddy, Go
# to build, OpenTofu, git, openssl), creates the forge user and directories,
# builds the binaries, generates secrets and Temporal certificates, writes
# the settings, starts Postgres and Temporal, forge-api, forge-worker and
# Caddy, creates the first administrator and runs the readiness preflight.
#
# Running it again is safe: it keeps existing secrets, certificates and
# settings, rebuilds, and restarts the services. Use that to update
# (git pull first) or to switch the backend:
#
#   sudo /opt/forge/deploy/install.sh --backend real
#
# A first install runs the "dryrun" backend: fake cloud, Falcon and Splunk,
# against its own database (forge_dryrun) with demo images, so you can
# submit a request straight away and watch it reach "ready". Fill in
# /etc/forge/worker.yaml and secrets.env from the team replies, then switch
# to "real" (database forge). See deploy/control-plane/README.md.
#
# Options (each also as an environment variable):
#   --host NAME              FORGE_HOST     public DNS name (default: kept, else hostname -f)
#   --admin-email ADDR       FORGE_ADMIN_EMAIL     first administrator (local sign-in)
#   --admin-name NAME        FORGE_ADMIN_NAME      their name (default: from the address)
#   --admin-password-file F  FORGE_ADMIN_PASSWORD_FILE  password (one line); else asked
#   --email-domains LIST     FORGE_EMAIL_DOMAINS   who may register (default: admin's domain)
#   --backend dryrun|real    FORGE_BACKEND  (default: kept, else dryrun)
#   --tls-cert F --tls-key F FORGE_TLS_CERT/KEY    certificate for the host name, from
#                                                  your internal CA (default: self-signed)
#   --no-firewall            leave firewalld / ufw alone (default: open 443)
#   --skip-preflight         do not run scripts/preflight.sh at the end
#
# Supported: Ubuntu 22.04/24.04, Rocky/RHEL/AlmaLinux 8/9; x86_64 with systemd.
# Log: /var/log/forge-install.log. Secrets are never printed.
set -euo pipefail

# Pinned downloads, each checked against the publisher's checksum.
GO_VERSION=1.27.4
GO_SHA256=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
CADDY_VERSION=2.11.9
CADDY_SHA512=0e85544340290a16ce4bfb76fe7d65e9de1bf3a6e67f5ccfff30b30d27ea4c73e078077b7bf3e58ae60b6b12e44327705287059c775bca5782e8ee85ea7edd75
# Docker's repository signing keys (deb and rpm repositories differ).
DOCKER_FPR_DEB=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
DOCKER_FPR_RPM=060A61C51B558A7F742B77AAC52FEB6B621E9F35

FORGE_HOME=/opt/forge
ETC=/etc/forge
CP=$FORGE_HOME/deploy/control-plane
LOG=/var/log/forge-install.log

HOST="${FORGE_HOST:-}"
ADMIN_EMAIL="${FORGE_ADMIN_EMAIL:-}"
ADMIN_NAME="${FORGE_ADMIN_NAME:-}"
ADMIN_PW_FILE="${FORGE_ADMIN_PASSWORD_FILE:-}"
EMAIL_DOMAINS="${FORGE_EMAIL_DOMAINS:-}"
BACKEND="${FORGE_BACKEND:-}"
TLS_CERT="${FORGE_TLS_CERT:-}"
TLS_KEY="${FORGE_TLS_KEY:-}"
FIREWALL=1
PREFLIGHT=1
ARGS=("$@")

step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '    %s\n' "$*"; }
warn() { printf '    warning: %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST=$2; shift 2 ;;
    --admin-email) ADMIN_EMAIL=$2; shift 2 ;;
    --admin-name) ADMIN_NAME=$2; shift 2 ;;
    --admin-password-file) ADMIN_PW_FILE=$2; shift 2 ;;
    --email-domains) EMAIL_DOMAINS=$2; shift 2 ;;
    --backend) BACKEND=$2; shift 2 ;;
    --tls-cert) TLS_CERT=$2; shift 2 ;;
    --tls-key) TLS_KEY=$2; shift 2 ;;
    --no-firewall) FIREWALL=""; shift ;;
    --skip-preflight) PREFLIGHT=""; shift ;;
    -h|--help) usage 0 ;;
    *) printf 'error: unknown option %s\n\n' "$1" >&2; usage 2 ;;
  esac
done

case "$BACKEND" in ""|dryrun|real) ;; *) die "--backend must be dryrun or real" ;; esac
if [ -n "$TLS_CERT$TLS_KEY" ] && { [ ! -r "$TLS_CERT" ] || [ ! -r "$TLS_KEY" ]; }; then
  die "--tls-cert and --tls-key must both name readable files"
fi
[ -z "$ADMIN_PW_FILE" ] || [ -r "$ADMIN_PW_FILE" ] || die "cannot read $ADMIN_PW_FILE"

# ------------------------------------------------------------------ helpers

# kv_get FILE KEY: value of KEY=value (last one wins), empty if absent.
kv_get() { [ -r "$1" ] && sed -n "s/^$2=//p" "$1" | tail -n 1 || true; }

# kv_set FILE KEY VALUE: replace KEY's line (or a commented "# KEY=" line), else append.
kv_set() {
  local f=$1 k=$2 v=$3 tmp
  tmp=$(mktemp)
  awk -v k="$k" -v v="$v" '
    !done && ($0 ~ "^" k "=" || $0 ~ "^# *" k "=") { print k "=" v; done = 1; next }
    $0 ~ "^" k "=" { next }
    { print }
    END { if (!done) print k "=" v }' "$f" >"$tmp"
  cat "$tmp" >"$f"   # keeps the file's owner and mode
  rm -f "$tmp"
}

# kv_unset FILE KEY: comment KEY's line out.
kv_unset() { sed -i "s|^$2=|# $2=|" "$1"; }

# placeholder VALUE: true when empty or still an example value.
placeholder() {
  case "$1" in ""|*REPLACE*|*"<"*">"*|*internal.corp*|*corp.io*|*TBD*) return 0 ;; *) return 1 ;; esac
}

# fetch URL FILE ALGO SUM: download and verify, or fail.
fetch() {
  curl -fsSL --retry 3 -o "$2" "$1" || die "download failed: $1"
  echo "$4  $2" | "${3}sum" -c --quiet - || die "checksum mismatch for $1; refusing it"
}

# ------------------------------------------------------------- preconditions

[ "$(id -u)" = 0 ] || die "run as root: sudo $0 ${ARGS[*]}"
[ -d /run/systemd/system ] || die "systemd is not running on this host"
[ "$(uname -m)" = x86_64 ] || die "only x86_64 is supported (this is $(uname -m))"
[ -r /etc/os-release ] || die "/etc/os-release missing: unknown distribution"
# shellcheck disable=SC1091
. /etc/os-release
OS_MAJOR=${VERSION_ID%%.*}
case "$ID" in
  ubuntu) FAMILY=debian; case "$VERSION_ID" in 22.04|24.04) ;; *) die "Ubuntu $VERSION_ID is not supported (22.04 or 24.04)" ;; esac ;;
  rocky|rhel|almalinux) FAMILY=rhel; case "$OS_MAJOR" in 8|9) ;; *) die "$NAME $VERSION_ID is not supported (8 or 9)" ;; esac ;;
  *) die "$NAME is not supported (Ubuntu, Rocky, RHEL or AlmaLinux)" ;;
esac

# The services expect the code at /opt/forge.
SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
if [ "$SRC" != "$FORGE_HOME" ]; then
  if [ -e "$FORGE_HOME" ]; then
    die "$FORGE_HOME already exists: run $FORGE_HOME/deploy/install.sh instead (git pull there to update)"
  fi
  step "Copying the checkout to $FORGE_HOME"
  mkdir -p "$FORGE_HOME"
  cp -a "$SRC/." "$FORGE_HOME"
  chown -R root:root "$FORGE_HOME"
  exec "$FORGE_HOME/deploy/install.sh" "${ARGS[@]}"
fi
cd "$FORGE_HOME"

# Everything from here on goes to the log as well.
touch "$LOG" && chmod 0600 "$LOG"
exec > >(tee -a "$LOG") 2>&1
printf '\n######## forge install %s on %s (%s)\n' "$(date -u +%FT%TZ)" "$(hostname)" "$PRETTY_NAME"

# ------------------------------------------------------------------ packages

step "Installing packages ($PRETTY_NAME)"
if [ "$FAMILY" = debian ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl git make openssl unzip gnupg tar >/dev/null
else
  pkgs=(ca-certificates git make openssl unzip gnupg2 tar)
  command -v curl >/dev/null 2>&1 || pkgs+=(curl)   # curl-minimal is already there on EL9
  dnf install -y -q "${pkgs[@]}" >/dev/null
fi
ok "base packages present"

step "Docker Engine with the compose plugin"
if docker compose version >/dev/null 2>&1; then
  ok "already installed: $(docker --version)"
else
  tmpkey=$(mktemp)
  if [ "$FAMILY" = debian ]; then
    base=https://download.docker.com/linux/ubuntu; want=$DOCKER_FPR_DEB
  elif [ "$ID" = rhel ]; then
    base=https://download.docker.com/linux/rhel; want=$DOCKER_FPR_RPM
  else
    base=https://download.docker.com/linux/centos; want=$DOCKER_FPR_RPM
  fi
  curl -fsSL --retry 3 -o "$tmpkey" "$base/gpg" || die "cannot download Docker's signing key"
  got=$(gpg --show-keys --with-colons "$tmpkey" 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')
  [ "$got" = "$want" ] || die "Docker signing key fingerprint $got is not the pinned $want; refusing the repository"
  if [ "$FAMILY" = debian ]; then
    install -d -m 0755 /etc/apt/keyrings
    install -m 0644 "$tmpkey" /etc/apt/keyrings/docker.asc
    cat >/etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: $base
Suites: $VERSION_CODENAME
Components: stable
Architectures: amd64
Signed-By: /etc/apt/keyrings/docker.asc
EOF
    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
  else
    install -m 0644 "$tmpkey" /etc/pki/rpm-gpg/docker.asc
    rpm --import /etc/pki/rpm-gpg/docker.asc
    cat >/etc/yum.repos.d/docker-ce.repo <<EOF
[docker-ce-stable]
name=Docker CE Stable
baseurl=$base/$OS_MAJOR/x86_64/stable
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/docker.asc
EOF
    # EL8 ships podman/buildah, which conflict with containerd.io.
    dnf install -y -q --allowerasing docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
  fi
  rm -f "$tmpkey"
  ok "installed $(docker --version)"
fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker info >/dev/null 2>&1 || die "Docker is installed but not running: journalctl -u docker"

step "Go $GO_VERSION (to build Forge)"
if [ "$(/usr/local/go/bin/go env GOVERSION 2>/dev/null || true)" = "go$GO_VERSION" ]; then
  ok "already installed"
else
  t=$(mktemp -d)
  fetch "https://go.dev/dl/go$GO_VERSION.linux-amd64.tar.gz" "$t/go.tgz" sha256 "$GO_SHA256"
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "$t/go.tgz"
  rm -rf "$t"
  ok "installed in /usr/local/go"
fi
want_go=$(sed -n 's/^go //p' go.mod)
[ "$want_go" = "$GO_VERSION" ] || warn "go.mod asks for Go $want_go but this script pins $GO_VERSION: update GO_VERSION/GO_SHA256"

step "OpenTofu (the worker runs it)"
scripts/install-tofu.sh /usr/local/bin

step "Caddy $CADDY_VERSION (TLS in front of the portal)"
if [ "$(/usr/local/bin/caddy version 2>/dev/null | awk '{print $1}')" = "v$CADDY_VERSION" ]; then
  ok "already installed"
else
  t=$(mktemp -d)
  fetch "https://github.com/caddyserver/caddy/releases/download/v$CADDY_VERSION/caddy_${CADDY_VERSION}_linux_amd64.tar.gz" \
    "$t/caddy.tgz" sha512 "$CADDY_SHA512"
  tar -C "$t" -xzf "$t/caddy.tgz" caddy
  install -m 0755 "$t/caddy" /usr/local/bin/caddy
  rm -rf "$t"
  ok "installed /usr/local/bin/caddy"
fi
getent group caddy >/dev/null || groupadd --system caddy
getent passwd caddy >/dev/null ||
  useradd --system --gid caddy --home-dir /var/lib/caddy --create-home --shell /usr/sbin/nologin caddy

# ------------------------------------------------------------ user and build

step "User forge and directories"
getent passwd forge >/dev/null ||
  useradd --system --user-group --home-dir /var/lib/forge --create-home --shell /usr/sbin/nologin forge
install -d -o forge -g forge -m 0750 /var/lib/forge /var/lib/forge/artifacts /var/lib/forge/tofu
install -d -o root -g forge -m 0750 "$ETC"
ok "forge user, /var/lib/forge, $ETC"

step "Building Forge"
PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local make -s build
ok "$(find bin -maxdepth 1 -type f -name 'forge*' | wc -l) binaries in $FORGE_HOME/bin"

# ------------------------------------------------------- secrets and settings

step "Secrets and Temporal certificates (existing values are kept)"
"$CP/gen-secrets.sh" | sed 's/^/    /'
"$CP/gen-temporal-certs.sh" | sed 's/^/    /'

step "Settings in $ETC"
first_install=""
[ -e "$ETC/worker.env" ] || first_install=1
for f in forge api worker; do
  if [ -e "$ETC/$f.env" ]; then ok "kept $f.env"
  else install -o root -g forge -m 0640 "$CP/$f.env.example" "$ETC/$f.env"; ok "wrote $f.env"; fi
done
if [ -e "$ETC/worker.yaml" ]; then ok "kept worker.yaml"
else install -o root -g forge -m 0640 deploy/worker.example.yaml "$ETC/worker.yaml"; ok "wrote worker.yaml (example: fill in before --backend real)"; fi

API=$ETC/api.env WORKER=$ETC/worker.env SECRETS=$ETC/secrets.env

# Host name: flag, else the one already configured, else this machine's.
if [ -z "$HOST" ]; then
  cur=$(kv_get "$API" FORGE_PUBLIC_URL); cur=${cur#https://}; cur=${cur%%/*}
  if placeholder "$cur"; then HOST=$(hostname -f 2>/dev/null || hostname); else HOST=$cur; fi
fi
kv_set "$API" FORGE_PUBLIC_URL "https://$HOST"
ok "public address https://$HOST"

# Sign-in: local accounts until the IdP is connected (keep OIDC if it is configured).
if [ "$(kv_get "$API" FORGE_AUTH)" != oidc ]; then
  kv_set "$API" FORGE_AUTH local
  [ -n "$EMAIL_DOMAINS" ] || EMAIL_DOMAINS=$(kv_get "$API" FORGE_EMAIL_DOMAINS)
  [ -n "$EMAIL_DOMAINS" ] || EMAIL_DOMAINS=${ADMIN_EMAIL#*@}
  if [ -z "$EMAIL_DOMAINS" ] && [ -t 0 ]; then
    read -r -p "    Email domain(s) allowed to register (comma list, e.g. corp.io): " EMAIL_DOMAINS
  fi
  [ -n "$EMAIL_DOMAINS" ] || die "give --admin-email or --email-domains: local sign-in needs FORGE_EMAIL_DOMAINS"
  kv_set "$API" FORGE_EMAIL_DOMAINS "$EMAIL_DOMAINS"
  ok "sign-in: local accounts for @${EMAIL_DOMAINS//,/, @}"
fi
# Example Vault address: leave renewal off until the real one is filled in.
if [ "$(kv_get "$API" VAULT_ADDR)" = "https://vault.internal.corp:8200" ]; then
  kv_unset "$API" VAULT_ADDR
  ok "VAULT_ADDR not set yet: SSH certificate renewal stays off"
fi

# Backend: flag, else what is configured, else dryrun on a first install.
if [ -z "$BACKEND" ]; then
  if [ -n "$first_install" ]; then BACKEND=dryrun; else BACKEND=$(kv_get "$WORKER" FORGE_BACKEND); BACKEND=${BACKEND:-real}; fi
fi
kv_set "$WORKER" FORGE_BACKEND "$BACKEND"
url=$(kv_get "$SECRETS" FORGE_DATABASE_URL)
if [ "$BACKEND" = dryrun ]; then
  DB=forge_dryrun
  kv_set "$WORKER" FORGE_CALLBACK_URL "http://127.0.0.1:8080/api/v1/callback"
else
  DB=forge
  kv_unset "$WORKER" FORGE_CALLBACK_URL
fi
kv_set "$SECRETS" FORGE_DATABASE_URL "$(printf '%s' "$url" | sed -E "s|/[a-z_]+\?|/$DB?|")"
ok "worker backend $BACKEND, database $DB"

# ------------------------------------------------------------------- services

step "Postgres and Temporal (Docker)"
compose() { docker compose --env-file "$SECRETS" -f "$CP/compose.yaml" "$@"; }
compose pull -q
compose up -d --wait --wait-timeout 300 || { compose ps; compose logs --tail 40 temporal; die "Postgres or Temporal did not become healthy"; }
if [ "$DB" != forge ]; then
  have=$(compose exec -T postgres psql -U forge -d forge -tAc "SELECT 1 FROM pg_database WHERE datname = '$DB'")
  [ "$have" = 1 ] || compose exec -T postgres createdb -U forge "$DB"
fi
ok "healthy; database $DB ready"

step "forge-api and forge-worker"
install -m 0644 "$CP/forge-api.service" "$CP/forge-worker.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable forge-worker forge-api >/dev/null 2>&1
systemctl restart forge-worker forge-api
for _ in $(seq 60); do curl -fsS -o /dev/null http://127.0.0.1:8080/healthz 2>/dev/null && break; sleep 1; done
curl -fsS -o /dev/null http://127.0.0.1:8080/healthz ||
  { journalctl -u forge-api -n 30 --no-pager; die "forge-api did not answer on 127.0.0.1:8080"; }
sleep 3
systemctl is-active --quiet forge-worker ||
  { journalctl -u forge-worker -n 30 --no-pager; die "forge-worker is not running"; }
ok "both running (journalctl -u forge-api -u forge-worker)"

# Runs a Forge command with the database URL in its environment (not on a command line).
with_db() (
  FORGE_DATABASE_URL=$(kv_get "$SECRETS" FORGE_DATABASE_URL)
  export FORGE_DATABASE_URL
  "$@"
)

if [ "$BACKEND" = dryrun ]; then
  step "Demo images (dryrun database only)"
  with_db bin/forge-imagereg import -images catalog/images.yaml | sed 's/^/    /'
fi

if [ -n "$ADMIN_EMAIL" ] && [ "$(kv_get "$API" FORGE_AUTH)" = local ]; then
  step "Administrator $ADMIN_EMAIL (database $DB)"
  [ -n "$ADMIN_NAME" ] || ADMIN_NAME=$(printf '%s' "${ADMIN_EMAIL%@*}" | tr '._-' '   ')
  pw=""
  if [ -n "$ADMIN_PW_FILE" ]; then
    pw=$(head -n 1 "$ADMIN_PW_FILE")
  elif [ -r /dev/tty ] && [ -t 0 ]; then
    read -r -s -p "    Password for $ADMIN_EMAIL (12+ characters): " pw </dev/tty; echo
    read -r -s -p "    Again: " pw2 </dev/tty; echo
    [ "$pw" = "$pw2" ] || die "the passwords differ"
  fi
  if [ -z "$pw" ]; then
    warn "no password given (no terminal and no --admin-password-file): create the administrator later with"
    warn "  sudo $0 --admin-email $ADMIN_EMAIL"
  else
    if out=$(printf '%s\n' "$pw" | with_db bin/forge-api create-admin -email "$ADMIN_EMAIL" -name "$ADMIN_NAME" 2>&1); then
      ok "$out"
    else
      case "$out" in *"already exists"*) ok "$ADMIN_EMAIL already exists" ;; *) die "create-admin: $out" ;; esac
    fi
  fi
  unset pw pw2
fi

step "Caddy: TLS for $HOST"
install -d -o root -g caddy -m 0750 /etc/caddy/tls
install -d -o root -g root -m 0755 /etc/caddy
if [ -n "$TLS_CERT" ]; then
  install -o root -g caddy -m 0644 "$TLS_CERT" /etc/caddy/tls/forge.crt
  install -o root -g caddy -m 0640 "$TLS_KEY" /etc/caddy/tls/forge.key
  ok "installed the given certificate"
elif [ -e /etc/caddy/tls/forge.crt ]; then
  ok "kept /etc/caddy/tls/forge.crt"
else
  case "$HOST" in *[!0-9.]*) san="DNS:$HOST" ;; *) san="IP:$HOST" ;; esac
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 730 -sha256 \
    -subj "/CN=$HOST" -addext "subjectAltName=$san" \
    -keyout /etc/caddy/tls/forge.key -out /etc/caddy/tls/forge.crt 2>/dev/null
  chown root:caddy /etc/caddy/tls/forge.key /etc/caddy/tls/forge.crt
  chmod 0640 /etc/caddy/tls/forge.key; chmod 0644 /etc/caddy/tls/forge.crt
  warn "self-signed certificate for $HOST: replace it with one from your internal CA"
  warn "  (sudo $0 --tls-cert host.crt --tls-key host.key); VMs cannot call back until then"
fi
marker="# Written by deploy/install.sh; it rewrites this file unless you delete this line."
if [ ! -e /etc/caddy/Caddyfile ] || grep -qF "$marker" /etc/caddy/Caddyfile; then
  { echo "$marker"; sed "s|^forge.internal.corp {|$HOST {|" "$CP/Caddyfile.example"; } >/etc/caddy/Caddyfile
  ok "wrote /etc/caddy/Caddyfile"
else
  ok "kept /etc/caddy/Caddyfile (yours)"
fi
/usr/local/bin/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 ||
  { /usr/local/bin/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile; die "Caddyfile is invalid"; }
cat >/etc/systemd/system/caddy.service <<'EOF'
# Written by deploy/install.sh (Caddy's own unit, binary in /usr/local/bin).
[Unit]
Description=Caddy (TLS for SecOps VM Forge)
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable caddy >/dev/null 2>&1
systemctl restart caddy
code=000
for _ in $(seq 20); do
  code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve "$HOST:443:127.0.0.1" "https://$HOST/healthz" || true)
  [ "$code" = 200 ] && break; sleep 1
done
[ "$code" = 200 ] || { journalctl -u caddy -n 20 --no-pager; die "https://$HOST/healthz answered $code through Caddy"; }
ok "https://$HOST answers"

if [ -n "$FIREWALL" ]; then
  if systemctl is-active --quiet firewalld 2>/dev/null; then
    firewall-cmd -q --permanent --add-service=https && firewall-cmd -q --reload && ok "firewalld: https open"
  elif command -v ufw >/dev/null 2>&1 && [[ "$(ufw status 2>/dev/null)" == *"Status: active"* ]]; then
    ufw allow 443/tcp >/dev/null && ok "ufw: 443/tcp open"
  fi
fi

# ------------------------------------------------------------------- summary

if [ -n "$PREFLIGHT" ]; then
  step "Readiness preflight (what other teams still have to supply)"
  scripts/preflight.sh control-plane || true
fi

cat <<EOF

==> Forge is running: https://$HOST  (backend $BACKEND, database $DB)

    Sign in:   https://$HOST/auth/login${ADMIN_EMAIL:+ as $ADMIN_EMAIL (set up two-step sign-in first)}
    Others:    register at /auth/register; approve them on /admin/users
    Logs:      journalctl -u forge-api -u forge-worker -u caddy; docker compose -f $CP/compose.yaml logs
    Settings:  $ETC (api.env, worker.env, worker.yaml, secrets.env); install log $LOG

    Before real use:
    - move $ETC/temporal-tls/ca.key to your secret store and delete it here
    - replace the TLS certificate if it is self-signed (--tls-cert/--tls-key)
    - fill in $ETC/worker.yaml and add VAULT_TOKEN, FALCON_CLIENT_ID/SECRET and
      SIEM_TOKEN to secrets.env, then: sudo $0 --backend real --admin-email you@...
      (the real database has its own accounts; the dryrun one can be dropped)
EOF
