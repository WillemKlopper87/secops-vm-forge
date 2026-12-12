# shellcheck shell=bash
# Shared helpers for the build scripts. Source it; do not run it.
#
# Every pipeline step lives in these scripts so it runs the same from a
# laptop, a build VM (systemd timer), or any CI system. CI files only call
# `make <target>`.
#
#   DRY_RUN=1   print the commands that change things instead of running them

set -euo pipefail

FORGE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$FORGE_ROOT"

CATALOG="${CATALOG:-catalog/catalog.yaml}"
BUILDS_FILE="${BUILDS_FILE:-infra/packer/builds.json}"
DRY_RUN="${DRY_RUN:-}"

# Pinned Go-based tool versions (run via `go run module@version`). Bump here
# only; Dependabot does not track these. Trivy and gitleaks are checksum-pinned
# release binaries (install-trivy.sh, install-gitleaks.sh).
export GOVULNCHECK="golang.org/x/vuln/cmd/govulncheck@v1.11.0"
export STATICCHECK="honnef.co/go/tools/cmd/staticcheck@v0.8.2"
export GOSEC="github.com/securego/gosec/v2/cmd/gosec@v2.30.0"

log()  { printf '==> %s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

# run CMD...: runs it, or prints it (shell-quoted) when DRY_RUN is set.
run() {
  if [ -n "$DRY_RUN" ]; then
    printf '[dry-run]' >&2
    printf ' %q' "$@" >&2
    printf '\n' >&2
  else
    "$@"
  fi
}

need() {
  local t
  for t in "$@"; do
    command -v "$t" >/dev/null 2>&1 && continue
    if [ -n "$DRY_RUN" ]; then
      warn "$t is not installed (ignored for the dry run)"
    else
      die "$t is not installed (needed by $(basename "$0"))"
    fi
  done
}

# require VAR...: fails listing every unset variable at once.
require() {
  local v missing=()
  for v in "$@"; do
    [ -n "${!v:-}" ] || missing+=("$v")
  done
  [ "${#missing[@]}" -eq 0 ] || die "set ${missing[*]} (see scripts/image-factory.env.example)"
}

# builds [ONLY]: tab-separated "source distro target builder provider" lines,
# validated against the catalog by forge-imagereg (no jq needed).
builds() {
  go run ./cmd/forge-imagereg builds -catalog "$CATALOG" -builds "$BUILDS_FILE" -only "${1:-}"
}

# Azure gallery versions must be Major.Minor.Patch integers without leading
# zeros; YYYY.M.DDHHMM sorts correctly and is unique per minute.
default_version() {
  local y m p
  y=$(date -u +%Y)
  m=$((10#$(date -u +%m)))
  p=$((10#$(date -u +%d%H%M)))
  printf '%s.%s.%s\n' "$y" "$m" "$p"
}
