#!/usr/bin/env bash
# Installs the pinned OpenTofu release after checking its SHA-256, so CI and
# the worker host run the version the modules are tested with.
#
#   scripts/install-tofu.sh [DIR]     DIR defaults to build/bin
#   sudo scripts/install-tofu.sh /usr/local/bin    (worker host, see deploy/worker.example.yaml)
#
# To upgrade: change TOFU_VERSION and TOFU_SHA256 together, taking the hash
# from tofu_<version>_SHA256SUMS on the GitHub release (checked against its
# signature), then run make check.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

TOFU_VERSION=1.13.11
TOFU_SHA256=3bbd03884e96daa05e11c94ae3d785ba4506d945993c636868eb9b847e3298ba # linux_amd64

dir="${1:-build/bin}"
need curl sha256sum unzip
[ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ] || die "only linux amd64 is pinned"

if [ -x "$dir/tofu" ] && "$dir/tofu" version | head -n1 | grep -qx "OpenTofu v$TOFU_VERSION"; then
  log "OpenTofu $TOFU_VERSION already in $dir"
  exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
zip="tofu_${TOFU_VERSION}_linux_amd64.zip"
log "downloading OpenTofu $TOFU_VERSION"
curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$zip" \
  "https://github.com/opentofu/opentofu/releases/download/v${TOFU_VERSION}/${zip}"
echo "$TOFU_SHA256  $tmp/$zip" | sha256sum -c --quiet - || die "checksum mismatch for $zip"
unzip -q -o "$tmp/$zip" tofu -d "$tmp"
mkdir -p "$dir"
install -m 0755 "$tmp/tofu" "$dir/tofu"
log "installed $("$dir/tofu" version | head -n1) to $dir"
