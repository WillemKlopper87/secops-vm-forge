#!/usr/bin/env bash
# Provisioning bundle: test, lint, build, sign, verify, publish.
#
#   scripts/bundle-publish.sh
#
#   FORGE_BUNDLE_SIGNING_KEY       base64 Ed25519 seed (from forge-bundle keygen), or
#   FORGE_BUNDLE_SIGNING_KEY_FILE  a 0600 file holding it
#   BUNDLE_PUBKEY                  default: forge_bundle_pubkey from infra/ansible/group_vars/all.yml
#                                  (the key baked into images; the bundle is verified against it)
#   BUNDLE_BUCKET                  S3 bucket to publish to; unset = build and verify only
#   AWS_ENDPOINT_URL_S3            optional, for S3-compatible stores (MinIO, etc.)
#   BUNDLE_COMMIT                  default: git HEAD (the tree must be clean)
#   SKIP_LINT=1, DRY_RUN=1
#
# After publishing, set the worker's bundle.commit to the printed commit.
# Configuration arrives as environment variables, checked by require().
# shellcheck source=scripts/lib.sh disable=SC2154
source "$(dirname "$0")/lib.sh"

need go git

# Keep the signing key out of the environment of tests and linters: only the
# signing command gets it.
signing_key="${FORGE_BUNDLE_SIGNING_KEY:-}"
unset FORGE_BUNDLE_SIGNING_KEY
COMMIT="${BUNDLE_COMMIT:-$(git rev-parse HEAD)}"
if [ -z "${BUNDLE_COMMIT:-}" ] && [ -n "$(git status --porcelain -- infra/ansible/provision catalog)" ]; then
  die "infra/ansible/provision or catalog has uncommitted changes: the bundle must match commit $COMMIT"
fi

log "go test (catalog <-> bundle pins)"
go test ./infra/ ./internal/bundle/

if grep -n '"REPLACE"' infra/ansible/provision/group_vars/all.yml; then
  die "fill every REPLACE pin before publishing a bundle"
fi

if [ -z "${SKIP_LINT:-}" ]; then
  need yamllint ansible-lint
  yamllint -c .yamllint infra/ansible/provision
  (cd infra/ansible && ansible-lint provision/site.yml)
fi

if [ -z "$signing_key" ] && [ -n "${FORGE_BUNDLE_SIGNING_KEY_FILE:-}" ]; then
  signing_key="$(cat "$FORGE_BUNDLE_SIGNING_KEY_FILE")"
fi
[ -n "$signing_key" ] || die "set FORGE_BUNDLE_SIGNING_KEY or FORGE_BUNDLE_SIGNING_KEY_FILE"
if [ -z "${BUNDLE_PUBKEY:-}" ]; then
  BUNDLE_PUBKEY=$(sed -nE 's/^forge_bundle_pubkey: "([A-Za-z0-9+\/=]{44})".*/\1/p' infra/ansible/group_vars/all.yml)
fi
require BUNDLE_PUBKEY

out="dist"
tgz="$out/bundle-$COMMIT.tar.gz"
log "build and sign $COMMIT"
go build -o bin/ ./cmd/forge-bundle
FORGE_BUNDLE_SIGNING_KEY="$signing_key" bin/forge-bundle build -src infra/ansible/provision -commit "$COMMIT" -out "$out"
bin/forge-bundle verify -bundle "$tgz" -commit "$COMMIT" -pubkey "$BUNDLE_PUBKEY"

if [ -z "${BUNDLE_BUCKET:-}" ]; then
  log "BUNDLE_BUCKET unset: built and verified $tgz, not published"
  exit 0
fi
need aws
run aws s3 cp "$tgz" "s3://$BUNDLE_BUCKET/forge/"
run aws s3 cp "$tgz.sig" "s3://$BUNDLE_BUCKET/forge/"
log "published bundle $COMMIT: set the worker's bundle.commit to $COMMIT"
