#!/usr/bin/env bash
# Register built images that pass the OpenSCAP gate.
#
#   IMAGE_VERSION=2026.12.31200 scripts/image-register.sh [ONLY]
#
# Reads build/evidence/<source>-<version>/ written by image-build.sh.
# forge-imagereg re-scores the ARF and re-checks the SBOM and CVE report, and
# refuses an image that fails either gate (an exception in
# catalog/cve-exceptions.yaml that has expired since the build counts as failed).
# With FORGE_DATABASE_URL set it writes to Postgres; otherwise it appends to
# catalog/images.yaml, which you review and commit (or OPEN_PR=1 to push a
# branch and open a pull request with the gh CLI).
# Configuration arrives as environment variables, checked by require().
# shellcheck source=scripts/lib.sh disable=SC2154
source "$(dirname "$0")/lib.sh"

ONLY="${1:-${ONLY:-}}"
[ -n "${IMAGE_VERSION:-}" ] || die "set IMAGE_VERSION to the version you built"
need go

registered=0 failed=()
while IFS=$'\t' read -r src distro target _builder provider; do
  ev="build/evidence/$src-$IMAGE_VERSION"
  if [ ! -f "$ev/arf.xml" ] || [ ! -f "$ev/packer-manifest.json" ] || [ ! -f "$ev/sbom.cdx.json" ] || [ ! -f "$ev/vulns.json" ]; then
    [ -n "$ONLY" ] && warn "$src: no evidence in $ev"
    continue
  fi
  case "$provider" in
    azure)
      require PKR_VAR_azure_subscription_id PKR_VAR_azure_gallery_resource_group PKR_VAR_azure_gallery_name
      ref="/subscriptions/$PKR_VAR_azure_subscription_id/resourceGroups/$PKR_VAR_azure_gallery_resource_group/providers/Microsoft.Compute/galleries/$PKR_VAR_azure_gallery_name/images/$distro-cis-l1/versions/$IMAGE_VERSION" ;;
    vsphere)
      require PKR_VAR_vsphere_template_folder
      ref="${PKR_VAR_vsphere_template_folder%/}/forge-$distro-cis-l1-$IMAGE_VERSION" ;;
    *) ref="" ;; # AWS: the AMI ID comes from the Packer manifest
  esac
  log "register $src"
  if run go run ./cmd/forge-imagereg register \
      -catalog "$CATALOG" -images catalog/images.yaml \
      -distro "$distro" -target "$target" -region "${PKR_VAR_region:-}" -build "$src" -ref "$ref" \
      -manifest "$ev/packer-manifest.json" -arf "$ev/arf.xml" -version "$IMAGE_VERSION"       -sbom "$ev/sbom.cdx.json" -vulns "$ev/vulns.json" -cve-exceptions catalog/cve-exceptions.yaml; then
    registered=$((registered + 1))
  else
    failed+=("$src")
  fi
done < <(builds "$ONLY")

if [ -z "${FORGE_DATABASE_URL:-}" ] && [ -z "$DRY_RUN" ] && ! git diff --quiet -- catalog/images.yaml; then
  if [ -n "${OPEN_PR:-}" ]; then
    need gh
    branch="images/$IMAGE_VERSION"
    git switch -c "$branch"
    git commit -m "images: register $IMAGE_VERSION" -- catalog/images.yaml
    git push origin "$branch"
    gh pr create --head "$branch" --title "Register golden images $IMAGE_VERSION" \
      --body "Registered by scripts/image-register.sh. Evidence: build/evidence/*-$IMAGE_VERSION on the build host."
    git switch - # leave the checkout on its branch so the next git pull --ff-only works
  else
    log "catalog/images.yaml updated: review and commit it (or rerun with OPEN_PR=1)"
  fi
fi

[ "${#failed[@]}" -eq 0 ] || die "not registered: ${failed[*]}"
log "$registered image(s) registered"
