#!/usr/bin/env bash
# Installs the pinned Trivy release after checking its SHA-256. The image
# factory uses it on the build host to turn each image's package inventory
# into an SBOM and scan it (scripts/image-cve-scan.sh). Trivy never runs on
# the golden image itself.
#
#   scripts/install-trivy.sh [DIR]     DIR defaults to build/bin
#   sudo scripts/install-trivy.sh /usr/local/bin    (build host)
#
# To upgrade: change TRIVY_VERSION and TRIVY_SHA256 together, taking the hash
# from trivy_<version>_checksums.txt on the GitHub release and checking it
# against the release asset digest GitHub shows. Trivy's release pipeline was
# compromised in March 2026 (GHSA-69fq-xp46-6x23): read the advisories before
# moving to a release less than a few weeks old.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

TRIVY_VERSION=0.76.2
TRIVY_SHA256=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf # Linux-64bit

dir="${1:-build/bin}"
need curl sha256sum tar
[ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ] || die "only linux amd64 is pinned"

if [ -x "$dir/trivy" ] && [ "$("$dir/trivy" --version 2>/dev/null | head -n1)" = "Version: $TRIVY_VERSION" ]; then
  log "Trivy $TRIVY_VERSION already in $dir"
  exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tgz="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
log "downloading Trivy $TRIVY_VERSION"
curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$tgz" \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${tgz}"
echo "$TRIVY_SHA256  $tmp/$tgz" | sha256sum -c --quiet - || die "checksum mismatch for $tgz"
tar -xzf "$tmp/$tgz" -C "$tmp" trivy
mkdir -p "$dir"
install -m 0755 "$tmp/trivy" "$dir/trivy"
log "installed $("$dir/trivy" --version | head -n1) to $dir"
