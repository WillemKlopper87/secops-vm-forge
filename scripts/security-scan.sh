#!/usr/bin/env bash
# Static and secret scans with pinned tool versions (see scripts/lib.sh).
# Usage: scripts/security-scan.sh vuln|staticcheck|gosec|secrets|all
#
#   vuln         govulncheck: known vulnerabilities reachable from our code
#   staticcheck  staticcheck ./...
#   gosec        gosec ./...; any finding fails the run. Justified false
#                positives carry an inline `#nosec Gxxx -- reason`.
#   secrets      gitleaks over the git history
# shellcheck source=scripts/lib.sh disable=SC2154
source "$(dirname "$0")/lib.sh"

need go git

# Tools are built with the toolchain go.mod asks for, so they can analyse it.
GOTOOLCHAIN="$(go list -m -f 'go{{.GoVersion}}' 2>/dev/null || echo local)"
[ "$GOTOOLCHAIN" = "local" ] || export GOTOOLCHAIN

case "${1:-all}" in
  vuln) go run "$GOVULNCHECK" ./... ;;
  staticcheck) go run "$STATICCHECK" ./... ;;
  gosec)
    go run "$GOSEC" -quiet ./... ;;
  secrets)
    scripts/install-gitleaks.sh >&2
    build/bin/gitleaks git -c .gitleaks.toml --no-banner --redact -v . ;;
  all)
    "$0" vuln; "$0" staticcheck; "$0" gosec; "$0" secrets ;;
  *) die "usage: $0 vuln|staticcheck|gosec|secrets|all" ;;
esac
