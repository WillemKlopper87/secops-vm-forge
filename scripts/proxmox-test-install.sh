#!/usr/bin/env bash
#
# SecOps VM Forge: install and smoke-test the control plane on a Proxmox VE
# host (Debian-based) using the dry-run backend.
#
# What this does NOT do: it does not provision VMs on Proxmox. The control
# plane's real backends are AWS, Azure and vSphere, and nothing in the repo
# uses a GPU. This script runs the full request flow (validate, preview,
# approval, apply, callback, gates, handover) with fakes, so you can see the
# product working on the Proxmox host before wiring real backends.
#
# Run from the repo root after `git pull`, as your normal user (not root):
#   chmod +x scripts/proxmox-test-install.sh
#   ./scripts/proxmox-test-install.sh            # install + start + smoke test
#
# Subcommands:
#   install   OS packages, Go (version from go.mod), Temporal CLI, build, config
#   start     Temporal dev server, forge-worker, forge-api (background)
#   smoke     validate, preview and apply a sample request, then wait for it
#   status    what is running and listening
#   stop      stop the background services
#   all       install, start, smoke (default)
#
# Environment overrides:
#   FORGE_TEST_DIR   state, config, logs and Temporal DB (default: ~/.forge-test)
#   RUN_TESTS=1      also run `go test ./...` during install (slow)
#
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE="${FORGE_TEST_DIR:-$HOME/.forge-test}"
ENV_FILE="$STATE/forge.env"
API_PORT=8080
TEMPORAL_PORT=7233
TEMPORAL_UI_PORT=8233
SAMPLE_MANIFEST="examples/dev-ml-sandbox.yaml"
SAMPLE_USER="dev@corp.io"

# Make sure a Go install from a previous run of this script is found.
export PATH="/usr/local/go/bin:$HOME/.local/bin:$PATH"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

need_cmd() { command -v "$1" >/dev/null 2>&1; }

usage() {
  sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '/^set -euo/d' -e 's/^# \{0,1\}//'
}

preflight() {
  if [ "$(id -u)" -eq 0 ]; then
    die "run this as your normal user; it calls sudo where root is needed"
  fi
  [ -f "$REPO/go.mod" ] || die "go.mod not found under $REPO: run this from the pulled repo"
  [ -r /etc/os-release ] || die "cannot read /etc/os-release"
  # shellcheck disable=SC1091
  . /etc/os-release
  case " $ID ${ID_LIKE:-} " in
    *" debian "*|*" ubuntu "*) ;;
    *) die "unsupported OS '$ID': this script expects Proxmox VE (Debian) or Ubuntu" ;;
  esac
  need_cmd sudo || die "sudo is required"
  if [ -f /etc/apt/sources.list.d/pve-enterprise.sources ] || [ -f /etc/apt/sources.list.d/pve-enterprise.list ]; then
    warn "Proxmox enterprise apt repo is configured. Without a subscription, apt-get update fails for it."
    warn "Switch to the no-subscription repo or disable pve-enterprise if the update below reports errors."
  fi
}

map_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) die "unsupported CPU architecture: $(uname -m)" ;;
  esac
}

report_gpu() {
  log "GPU check (informational only; the control plane does not use a GPU)"
  if need_cmd lspci; then
    lspci | grep -iE 'vga|3d controller|display' || echo "  no GPU reported by lspci"
  fi
  if need_cmd nvidia-smi; then
    nvidia-smi --query-gpu=name,driver_version --format=csv,noheader || true
  fi
}

install_packages() {
  log "Installing OS packages"
  sudo apt-get update || warn "apt-get update reported errors; continuing with the cached package lists"
  sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    git ca-certificates curl tar make openssl pciutils
}

install_go() {
  local want have arch tmp
  want="$(awk '$1=="go"{print $2; exit}' "$REPO/go.mod")"
  [ -n "$want" ] || die "could not read the Go version from go.mod"
  have=""
  if need_cmd go; then have="$(go env GOVERSION 2>/dev/null | sed 's/^go//')"; fi
  if [ "$have" = "$want" ]; then
    log "Go $want already installed"
    return
  fi
  arch="$(map_arch)"
  log "Installing Go $want to /usr/local/go"
  tmp="$(mktemp -d)"
  curl -fsSL "https://go.dev/dl/go${want}.linux-${arch}.tar.gz" -o "$tmp/go.tgz" \
    || die "could not download Go $want from go.dev (check the version in go.mod exists)"
  sudo rm -rf /usr/local/go
  sudo tar -C /usr/local -xzf "$tmp/go.tgz"
  rm -rf "$tmp"
  need_cmd go || die "go not found after install"
  log "Installed $(go version)"
}

install_temporal() {
  if need_cmd temporal; then
    log "Temporal CLI already installed: $(temporal --version | head -n1)"
    return
  fi
  local arch tmp bin
  arch="$(map_arch)"
  log "Installing Temporal CLI"
  tmp="$(mktemp -d)"
  curl -fsSL "https://temporal.download/cli/archive/latest?platform=linux&arch=${arch}" -o "$tmp/temporal.tgz" \
    || die "could not download the Temporal CLI"
  tar -xzf "$tmp/temporal.tgz" -C "$tmp"
  bin="$(find "$tmp" -type f -name temporal | head -n1)"
  [ -n "$bin" ] || die "temporal binary not found in the archive"
  sudo install -m 0755 "$bin" /usr/local/bin/temporal
  rm -rf "$tmp"
  log "Installed $(temporal --version | head -n1)"
}

build_forge() {
  log "Building Forge (make build)"
  (cd "$REPO" && go mod download && make build)
  if [ "${RUN_TESTS:-0}" = "1" ]; then
    log "Running go test ./..."
    (cd "$REPO" && go test ./...)
  fi
  ls "$REPO/bin"
}

write_config() {
  mkdir -p "$STATE"
  chmod 700 "$STATE"
  if [ -f "$ENV_FILE" ]; then
    log "Keeping existing $ENV_FILE"
    return
  fi
  log "Writing $ENV_FILE (callback key generated locally)"
  local key
  key="$(openssl rand -hex 32)"
  (umask 077 && cat >"$ENV_FILE" <<EOF
FORGE_CALLBACK_KEY=$key
FORGE_BACKEND=dryrun
FORGE_DEV_MODE=1
EOF
  )
}

pid_alive() {
  [ -f "$STATE/$1.pid" ] && kill -0 "$(cat "$STATE/$1.pid")" 2>/dev/null
}

# run_bg NAME COMMAND...: start COMMAND in the background with the env file
# loaded and the repo as working directory. Logs go to $STATE/NAME.log.
run_bg() {
  local name="$1"; shift
  if pid_alive "$name"; then
    log "$name already running (pid $(cat "$STATE/$name.pid"))"
    return
  fi
  ( cd "$REPO"; set -a; . "$ENV_FILE"; set +a; exec "$@" ) >>"$STATE/$name.log" 2>&1 &
  echo $! >"$STATE/$name.pid"
  log "Started $name (pid $!), log: $STATE/$name.log"
}

port_open() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

wait_port() {
  local port="$1" name="$2" i
  for i in $(seq 1 60); do
    if port_open "$port"; then return 0; fi
    sleep 1
  done
  die "$name is not listening on 127.0.0.1:$port; see $STATE/$name.log"
}

start_all() {
  [ -f "$ENV_FILE" ] || die "no config at $ENV_FILE: run '$0 install' first"
  [ -x "$REPO/bin/forge-api" ] && [ -x "$REPO/bin/forge-worker" ] || die "binaries missing: run '$0 install' first"
  mkdir -p "$STATE"
  run_bg temporal temporal server start-dev --headless --db-filename "$STATE/temporal.db"
  wait_port "$TEMPORAL_PORT" temporal
  run_bg forge-worker "$REPO/bin/forge-worker"
  run_bg forge-api "$REPO/bin/forge-api"
  wait_port "$API_PORT" forge-api
  log "Services are up"
}

stop_all() {
  local name
  for name in forge-api forge-worker temporal; do
    if pid_alive "$name"; then
      kill "$(cat "$STATE/$name.pid")" 2>/dev/null || true
      log "Stopped $name"
    fi
    rm -f "$STATE/$name.pid"
  done
}

status() {
  local name port
  for name in temporal forge-worker forge-api; do
    if pid_alive "$name"; then echo "  $name: running (pid $(cat "$STATE/$name.pid"))"; else echo "  $name: not running"; fi
  done
  for port in "$TEMPORAL_PORT" "$TEMPORAL_UI_PORT" "$API_PORT"; do
    if port_open "$port"; then echo "  127.0.0.1:$port: listening"; else echo "  127.0.0.1:$port: closed"; fi
  done
  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  cat <<EOF

From your workstation, the services are on this host's loopback. Use an SSH tunnel:
  ssh -N -L $API_PORT:127.0.0.1:$API_PORT -L $TEMPORAL_UI_PORT:127.0.0.1:$TEMPORAL_UI_PORT ${USER:-you}@${ip:-this-host}
Then open the Temporal UI at http://localhost:$TEMPORAL_UI_PORT
EOF
}

smoke() {
  [ -f "$ENV_FILE" ] || die "no config at $ENV_FILE: run '$0 install' first"
  port_open "$API_PORT" || die "forge-api is not running: run '$0 start' first"
  cd "$REPO"
  set -a; . "$ENV_FILE"; set +a
  export FORGE_DEV_USER="$SAMPLE_USER"

  log "Validate $SAMPLE_MANIFEST"
  bin/forgectl validate -f "$SAMPLE_MANIFEST"
  log "Preview $SAMPLE_MANIFEST"
  bin/forgectl preview -f "$SAMPLE_MANIFEST"
  log "Apply $SAMPLE_MANIFEST (dry run, waiting for the workflow to finish)"
  timeout 600 bin/forgectl apply -f "$SAMPLE_MANIFEST" -wait \
    || die "apply did not finish; check the Temporal UI and $STATE/forge-worker.log"
  log "Smoke test passed. Open the Temporal UI to see the request history."
}

install_all() {
  preflight
  install_packages
  report_gpu
  install_go
  install_temporal
  build_forge
  write_config
  log "Install complete. Next: $0 start  then  $0 smoke"
}

case "${1:-all}" in
  install) install_all ;;
  start)   preflight; start_all; status ;;
  smoke)   smoke ;;
  status)  status ;;
  stop)    stop_all ;;
  all)     install_all; start_all; smoke; status ;;
  -h|--help|help) usage ;;
  *) usage; exit 1 ;;
esac
