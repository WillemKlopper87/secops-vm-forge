#!/usr/bin/env bash
# Pre-build checks: Go tests (incl. infra consistency), tailoring drift,
# YAML/Ansible lint, Packer validate. Usage: scripts/check.sh
#
#   SKIP_LINT=1     skip yamllint/ansible-lint (e.g. on a box without Python)
#   SKIP_PACKER=1   skip packer validate
#   SKIP_VULN=1     skip the Go dependency vulnerability scan (needs network)
#   SKIP_TOFU=1     skip the OpenTofu module checks (run only when tofu is installed)
# Configuration arrives as environment variables, checked by require().
# shellcheck source=scripts/lib.sh disable=SC2154
source "$(dirname "$0")/lib.sh"

need go git

log "go test ./..."
go test ./...

if [ -z "${SKIP_VULN:-}" ]; then
  log "govulncheck (known vulnerabilities reachable from our code)"
  go run golang.org/x/vuln/cmd/govulncheck@latest ./...
else
  warn "dependency scan skipped (SKIP_VULN)"
fi

log "tailoring files are up to date"
go run ./cmd/forge-imagereg tailor -catalog "$CATALOG" -out infra/oscap >/dev/null
git diff --exit-code -- infra/oscap || die "infra/oscap is stale: run make tailor and commit"

if [ -z "${SKIP_LINT:-}" ]; then
  need yamllint ansible-lint
  log "yamllint + ansible-lint"
  yamllint -c .yamllint infra/ansible .github
  (cd infra/ansible && ansible-lint)
  if command -v shellcheck >/dev/null 2>&1; then
    log "shellcheck"
    shellcheck -x scripts/*.sh
  else
    warn "shellcheck not installed: shell scripts not linted (pip install shellcheck-py)"
  fi
else
  warn "lint skipped (SKIP_LINT)"
fi

if [ -z "${SKIP_PACKER:-}" ]; then
  need packer
  log "packer validate"
  packer init infra/packer >/dev/null
  packer fmt -check infra/packer
  packer validate -syntax-only infra/packer
else
  warn "packer validate skipped (SKIP_PACKER)"
fi

if [ -z "${SKIP_TOFU:-}" ] && command -v tofu >/dev/null 2>&1; then
  log "OpenTofu modules: fmt, validate, mocked plan tests"
  tofu fmt -check -recursive infra/tofu
  for m in infra/tofu/modules/*/; do
    (cd "$m" && tofu init -backend=false -input=false >/dev/null && tofu validate && tofu test)
  done
else
  warn "OpenTofu modules not checked (SKIP_TOFU, or tofu not installed)"
fi

log "checks passed"
