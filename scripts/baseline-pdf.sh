#!/usr/bin/env bash
# Build docs/Forge-Hardening-Baseline.pdf: the explained controls (Parts 1-3,
# from catalog/baseline.yaml and the registers) and the full CIS Level 1 and
# Level 2 checklist per distro (Part 4, from the pinned ComplianceAsCode
# content). Rebuild it after changing the catalog, the baseline or the
# content version.
#
#   make baseline-pdf
#   OUT=/tmp/baseline.pdf SSG_ZIP=/path/scap-security-guide-0.1.82.zip scripts/baseline-pdf.sh
#
#   SSG_ZIP   an already downloaded release zip; otherwise the pinned release
#             (forge_ssg_version in group_vars, about 175 MB) is downloaded
#   OUT       default docs/Forge-Hardening-Baseline.pdf
#   PY        python interpreter, default python3
#   RL9_DS    Rocky's ssg-rl9-ds.xml (from its scap-security-guide package),
#             for Rocky's exact list; without it Rocky gets the RHEL 9 list
#
# The zip is checked against forge_ssg_sha256 before use. Needs python3 with
# pyyaml, reportlab and defusedxml. Rocky's content is a distro package, not
# in the upstream release: get it with
#   docker run --rm -v "$PWD:/out" rockylinux/rockylinux:9 sh -c #     'dnf -q -y install scap-security-guide && cp /usr/share/xml/scap/ssg/content/ssg-rl9-ds.xml /out/'
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

PY="${PY:-python3}"
need "$PY" unzip curl sha256sum
VARS=infra/ansible/group_vars/all.yml
ver="$(sed -n 's/^forge_ssg_version: *"\([^"]*\)".*/\1/p' "$VARS")"
sum="$(sed -n 's/^forge_ssg_sha256: *"\([0-9a-f]*\)".*/\1/p' "$VARS")"
[ -n "$ver" ] && [ -n "$sum" ] || die "forge_ssg_version/forge_ssg_sha256 not found in $VARS"
OUT="${OUT:-docs/Forge-Hardening-Baseline.pdf}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
zip="${SSG_ZIP:-}"
if [ -z "$zip" ]; then
  zip="$work/ssg.zip"
  log "downloading scap-security-guide $ver"
  curl -fsSL -o "$zip" "https://github.com/ComplianceAsCode/content/releases/download/v$ver/scap-security-guide-$ver.zip"
fi
echo "$sum  $zip" | sha256sum -c --quiet - || die "$zip does not match forge_ssg_sha256"

mkdir "$work/ds"
for f in ssg-ubuntu2404-ds.xml ssg-rhel8-ds.xml ssg-rhel9-ds.xml; do
  unzip -q -j -o "$zip" "scap-security-guide-$ver/$f" -d "$work/ds"
done
if [ -n "${RL9_DS:-}" ]; then
  cp "$RL9_DS" "$work/ds/ssg-rl9-ds.xml"
fi
log "extracting CIS Level 1 and Level 2 profiles"
"$PY" -I scripts/baseline-pdf/cis_extract.py "$work/ds" "$work/cis_rules.json"
log "writing $OUT"
"$PY" scripts/baseline-pdf/baseline_pdf.py . "$OUT" "$work/cis_rules.json"
