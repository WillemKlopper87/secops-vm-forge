#!/usr/bin/env bash
# Checks for catalog changes (usually draft branches opened by forge-scaffold).
# Run it before merging a catalog branch.
#
#   scripts/catalog-check.sh [BASE]     BASE defaults to origin/main
#   ALL_MODULES=1 scripts/catalog-check.sh    converge every catalog module
#
# go test enforces builtin-only modules, pins matching the catalog, generated
# roles matching their reviewed forge-plan.json, and plans passing policy.
# Molecule then converges each changed catalog module whose checksums are
# filled, on Ubuntu 24.04, Rocky 9, RHEL 8 and RHEL 9 (UBI images). Molecule
# must run with ansible-core 2.16: 2.17+ cannot manage RHEL 8's
# platform-python 3.6 (needs molecule + Docker; skipped with
# a warning when molecule is not installed, or with SKIP_MOLECULE=1).
# docker-ce and vscode-server run in privileged systemd containers.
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

# Module ID for a role directory, from catalog.yaml (role names do not always
# follow the ID: golang-123 is catalog_golang).
module_for_role() {
  awk -v r="$1" '/^  - id:/{id=$3} $1=="ansibleRole:" && $2==r {print id}' "$CATALOG"
}
role_for_module() {
  awk -v m="$1" '/^  - id:/{id=$3} $1=="ansibleRole:" && id==m {print $2}' "$CATALOG"
}

if [ -n "${ALL_MODULES:-}" ]; then
  mapfile -t roles < <(awk '$1=="ansibleRole:" {print $2}' "$CATALOG" | sort -u)
else
  git rev-parse --verify -q "$BASE" >/dev/null || die "unknown base $BASE (git fetch, or pass a base ref)"
  mapfile -t roles < <(git diff --name-only "$BASE"...HEAD -- 'infra/ansible/provision/roles/catalog_*' \
    | sed -E 's#.*/roles/(catalog_[^/]+)/.*#\1#' | sort -u)
fi
mods=()
for r in "${roles[@]}"; do
  [ -n "$r" ] || continue
  m=$(module_for_role "$r")
  [ -n "$m" ] || die "role $r is not referenced by any catalog module"
  mods+=("$m")
done

# Modules whose roles start services or read sshd need systemd as PID 1:
# they use the catalog-systemd scenario (privileged containers). Rootless
# Docker cannot run those; SKIP_SYSTEMD_MOLECULE=1 skips them anyway.
SYSTEMD_MODULES="docker-ce vscode-server"

scenario_for() {
  case " $SYSTEMD_MODULES " in *" $1 "*) echo catalog-systemd ;; *) echo catalog ;; esac
}

systemd_ok() {
  [ -z "${SKIP_SYSTEMD_MOLECULE:-}" ] &&
    [[ "$(docker info --format '{{json .SecurityOptions}}' 2>/dev/null)" != *rootless* ]]
}

ready=()
for m in "${mods[@]}"; do
  [ -n "$m" ] || continue
  if [[ "$(awk -v m="  $m:" '$0==m{f=1;next} f&&/^  [a-z0-9-]+:$/{f=0} f' infra/ansible/provision/group_vars/all.yml)" == *REPLACE* ]]; then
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
    s="$(scenario_for "$m")"
    if [ "$s" = catalog-systemd ] && ! systemd_ok; then
      warn "$m needs privileged systemd containers (rootless Docker or SKIP_SYSTEMD_MOLECULE set): Molecule skipped, test it with a pilot build"
      continue
    fi
    log "molecule ($s): $m"
    (cd infra/ansible/provision && MOLECULE_MODULE_ID="$m" MOLECULE_MODULE_ROLE="$(role_for_module "$m")" \
      run molecule test -s "$s")
  done
fi
log "catalog checks passed"
