#!/usr/bin/env bash
# Golden image factory: build, gate and register images with Packer.
#
#   scripts/image-build.sh [ONLY]
#
# ONLY is a provider (aws | azure | vsphere) or a source name from
# infra/packer/builds.json; empty builds everything. Run it on a machine
# inside the build network (a build VM with a systemd timer, a laptop on VPN,
# or any CI runner). Configuration comes from the environment; see
# scripts/image-factory.env.example (the systemd unit loads it from
# /etc/forge/image-factory.env).
#
#   IMAGE_VERSION   default YYYY.M.DDHHMM (UTC)
#   SKIP_REGISTER=1 build and keep evidence, register later with image-register.sh
#   DRY_RUN=1       print the packer/register commands without running them
#
# Each source builds in turn; one failure does not stop the rest, and the
# script exits non-zero if any build or registration failed.
# Configuration arrives as environment variables, checked by require().
# shellcheck source=scripts/lib.sh disable=SC2154
source "$(dirname "$0")/lib.sh"

ONLY="${1:-${ONLY:-}}"
export IMAGE_VERSION="${IMAGE_VERSION:-$(default_version)}"
export PKR_VAR_image_version="$IMAGE_VERSION"

need go packer ansible-playbook ssh-keygen trivy
mapfile -t SELECTED < <(builds "$ONLY")
[ "${#SELECTED[@]}" -gt 0 ] || die "nothing to build"

if [ -z "${SIEM_CA_PEM:-}" ] && [ -n "${SIEM_CA_PEM_FILE:-}" ]; then
  SIEM_CA_PEM="$(cat "$SIEM_CA_PEM_FILE")"
  export SIEM_CA_PEM
fi
# Common Packer inputs; provider-specific ones are checked per build so an
# AWS-only box need not have vSphere credentials.
require FALCON_CID SIEM_CA_PEM PKR_VAR_ssh_allowed_cidrs

log "image version $IMAGE_VERSION: ${#SELECTED[@]} build(s)"
run make build
run packer init infra/packer

failed=()
for line in "${SELECTED[@]}"; do
  IFS=$'\t' read -r src distro target builder provider <<<"$line"
  log "build $src ($distro -> $target)"

  case "$provider" in
    aws)     require PKR_VAR_region PKR_VAR_subnet_id PKR_VAR_security_group_id ;;
    azure)   require PKR_VAR_azure_subscription_id PKR_VAR_azure_build_resource_group PKR_VAR_azure_gallery_resource_group PKR_VAR_azure_gallery_name
             need az ;;
    vsphere) require VSPHERE_SERVER VSPHERE_USER VSPHERE_PASSWORD PKR_VAR_vsphere_datacenter PKR_VAR_vsphere_cluster PKR_VAR_vsphere_template_folder ;;
  esac

  keydir=""
  if [ "$provider" = vsphere ]; then
    # One-time build key: injected through guestinfo, removed at seal, and
    # deleted here when the build ends.
    keydir=$(mktemp -d)
    trap 'rm -rf "$keydir"' EXIT
    ssh-keygen -q -t ed25519 -N "" -C "forge-build-$IMAGE_VERSION" -f "$keydir/key"
    export PKR_VAR_vsphere_build_ssh_key_file="$keydir/key"
    PKR_VAR_vsphere_build_ssh_pubkey="$(cat "$keydir/key.pub")"
    export PKR_VAR_vsphere_build_ssh_pubkey
  fi

  if [ "$distro" = rhel-8 ]; then
    # RHEL 8 modules must run on platform-python 3.6, which ansible-core
    # 2.17+ cannot target: use a pinned 2.16 for these builds only.
    el8="build/ansible-2.16"
    if [ ! -x "$el8/bin/ansible-playbook" ]; then
      need python3
      log "creating $el8 (ansible-core 2.16 for RHEL 8 builds)"
      run python3 -m venv "$el8"
      run "$el8/bin/pip" install -q "ansible-core>=2.16,<2.17"
      run "$el8/bin/ansible-galaxy" collection install -r infra/ansible/requirements.yml
    fi
    PKR_VAR_ansible_playbook_el8="$FORGE_ROOT/$el8/bin/ansible-playbook"
    export PKR_VAR_ansible_playbook_el8
  fi

  ok=1
  run packer build -color=false -only="forge-golden.$builder.$src" infra/packer || ok=""

  if [ -n "$keydir" ]; then
    rm -rf "$keydir"
    trap - EXIT
    unset PKR_VAR_vsphere_build_ssh_key_file PKR_VAR_vsphere_build_ssh_pubkey
  fi

  # Keep the evidence (ARF, report, gate scores, remediation playbook, SBOM
  # and CVE report) per build, pass or fail: it is the audit record for this
  # image version.
  ev="build/evidence/$src-$IMAGE_VERSION"
  if [ -z "$DRY_RUN" ]; then
    mkdir -p "$ev"
    for f in arf.xml report.html gate.json cis-remediation.yml sbom.cdx.json vulns.json cve-gate.json; do
      [ -f "build/$src/$f" ] && cp "build/$src/$f" "$ev/"
    done
    [ -f build/packer-manifest.json ] && cp build/packer-manifest.json "$ev/"
  fi

  if [ -z "$ok" ]; then
    warn "$src: packer build failed (evidence in $ev)"
    failed+=("$src")
    continue
  fi
  if [ -z "${SKIP_REGISTER:-}" ]; then
    "$(dirname "$0")/image-register.sh" "$src" || failed+=("$src (register)")
  fi
done

if [ "${#failed[@]}" -gt 0 ]; then
  die "failed: ${failed[*]}"
fi
log "done: $IMAGE_VERSION"
