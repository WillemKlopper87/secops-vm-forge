#!/usr/bin/env bash
# Checks for catalog changes (usually draft branches opened by forge-scaffold).
# Run it before merging a catalog branch.
#
#   scripts/catalog-check.sh [BASE]     BASE defaults to origin/main
#
# go test enforces builtin-only modules, pins matching the catalog, generated
# roles matching their reviewed forge-plan.json, and plans passing policy.
# Molecule then converges each changed catalog module whose checksums are
# filled, on Ubuntu 24.04 and Rocky 9 (needs molecule + Docker; skipped with
# a warning when molecule is not installed, or with SKIP_MOLECULE=1).
# Configuration arrives as environment variables, checked by require().
# shellcheck source=scripts/lib.sh disable=SC2154
source "$(dirname "$0")/lib.sh"

BASE="${1:-${BASE:-origin/main}}"
need go git

log "go test (catalog, pins, scaffold policy, re-render)"
go test ./infra/ ./internal/scaffold/ ./internal/catalog/ ./internal/manifest/

if [ -z "${SKIP_LINT:-}" ]; then
  need yamllint ansible-lint
  yamllint -c .yamllint infra/ansible/provision
  (cd infra/ansible && ansible-lint provision/site.yml)
fi

git rev-parse --verify -q "$BASE" >/dev/null || die "unknown base $BASE (git fetch, or pass a base ref)"
mapfile -t mods < <(git diff --name-only "$BASE"...HEAD -- 'infra/ansible/provision/roles/catalog_*' \
  | sed -E 's#.*/roles/catalog_([^/]+)/.*#\1#' | tr '_' '-' | sort -u)

ready=()
for m in "${mods[@]}"; do
  [ -n "$m" ] || continue
  if awk -v m="  $m:" '$0==m{f=1;next} f&&/^  [a-z0-9-]+:$/{f=0} f' infra/ansible/provision/group_vars/all.yml | grep -q REPLACE; then
    warn "$m still has REPLACE checksums: Molecule skipped until they are filled"
  else
    ready+=("$m")
  fi
done

if [ "${#ready[@]}" -eq 0 ]; then
  log "no changed catalog modules to converge"
elif [ -n "${SKIP_MOLECULE:-}" ] || ! command -v molecule >/dev/null 2>&1; then
  warn "molecule not run for: ${ready[*]} (install molecule + molecule-plugins[docker])"
else
  for m in "${ready[@]}"; do
    log "molecule: $m"
    (cd infra/ansible/provision && MOLECULE_MODULE_ID="$m" run molecule test -s catalog)
  done
fi
log "catalog checks passed"
