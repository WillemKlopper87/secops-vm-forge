#!/usr/bin/env bash
# Installs the pinned gitleaks release after checking its SHA-256.
#
#   scripts/install-gitleaks.sh [DIR]     DIR defaults to build/bin
#
# To upgrade: change GITLEAKS_VERSION and GITLEAKS_SHA256 together, taking the
# hash from gitleaks_<version>_checksums.txt on the GitHub release.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

GITLEAKS_VERSION=8.30.1
GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb # linux_x64

dir="${1:-build/bin}"
need curl sha256sum tar
[ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ] || die "only linux amd64 is pinned"

if [ -x "$dir/gitleaks" ] && "$dir/gitleaks" version 2>/dev/null | grep -qx "$GITLEAKS_VERSION"; then
  log "gitleaks $GITLEAKS_VERSION already in $dir"
  exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tgz="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
log "downloading gitleaks $GITLEAKS_VERSION"
curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$tgz" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${tgz}"
echo "$GITLEAKS_SHA256  $tmp/$tgz" | sha256sum -c --quiet - || die "checksum mismatch for $tgz"
tar -xzf "$tmp/$tgz" -C "$tmp" gitleaks
mkdir -p "$dir"
install -m 0755 "$tmp/gitleaks" "$dir/gitleaks"
log "installed gitleaks $("$dir/gitleaks" version) to $dir"
