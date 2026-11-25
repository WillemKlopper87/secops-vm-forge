#!/usr/bin/env bash
# Check the SIEM receiver the images forward to, before baking it into images.
#
#   SIEM_HOST=syslog.splunk.internal SIEM_CA_PEM_FILE=siem-ca.pem scripts/siem-check.sh
#   ... WRITE=1 scripts/siem-check.sh    # on success, set siem_host etc. in group_vars
#
#   SIEM_HOST         receiver hostname VMs connect to (required)
#   SIEM_PORT         default 6514
#   SIEM_TLS_NAME     name in the receiver's certificate; default SIEM_HOST
#   SIEM_CA_PEM_FILE  CA that signed the receiver's certificate (or SIEM_CA_PEM)
#   SIEM_CONNECT      host[:port] to connect to instead (e.g. via a jump/tunnel);
#                     the certificate is still checked against SIEM_TLS_NAME
#
# Optional, to prove the event is searchable the way Forge's gate searches:
#   SPLUNK_URL        management URL, e.g. https://splunk.internal:8089 (worker: siem.url)
#   SIEM_TOKEN        Splunk token with search on the index (worker secret SIEM_TOKEN)
#   SPLUNK_INDEX      default linux_hosts (worker: siem.index)
#   SPLUNK_CA_FILE    CA for the management URL if not publicly trusted
#
# Steps: TLS handshake with chain + hostname verification (what rsyslog's
# x509/name mode enforces), send one JSON event shaped like the images'
# ForgeJSON template carrying a fresh nonce, then search Splunk for it.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

need openssl
require SIEM_HOST
PORT="${SIEM_PORT:-6514}"
NAME="${SIEM_TLS_NAME:-$SIEM_HOST}"
CONNECT="${SIEM_CONNECT:-$SIEM_HOST:$PORT}"
case "$CONNECT" in *:*) ;; *) CONNECT="$CONNECT:$PORT" ;; esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "${SIEM_CA_PEM_FILE:-}" ]; then
  cp "$SIEM_CA_PEM_FILE" "$tmp/ca.pem"
elif [ -n "${SIEM_CA_PEM:-}" ]; then
  printf '%s\n' "$SIEM_CA_PEM" >"$tmp/ca.pem"
else
  die "set SIEM_CA_PEM_FILE (or SIEM_CA_PEM) to the CA that signed the receiver certificate"
fi
grep -q 'BEGIN CERTIFICATE' "$tmp/ca.pem" || die "the SIEM CA is not a PEM certificate"

tls() {
  openssl s_client -connect "$CONNECT" -servername "$NAME" -verify_hostname "$NAME" \
    -CAfile "$tmp/ca.pem" -verify_return_error "$@"
}

log "1/3 TLS to $CONNECT as $NAME"
if ! tls -brief </dev/null >"$tmp/hs.txt" 2>&1; then
  sed 's/^/    /' "$tmp/hs.txt" >&2
  die "TLS check failed: the receiver must present a certificate for $NAME signed by this CA"
fi
grep -E 'Protocol version|Verification|Peer certificate' "$tmp/hs.txt" | sed 's/^/    /' >&2

nonce=$(openssl rand -hex 16)
reqid="siemcheck-$(date -u +%Y%m%d%H%M%S)"
host=$(hostname 2>/dev/null || echo forge-siem-check)
line="request_id=$reqid nonce=$nonce"
event=$(printf '{"@timestamp":"%s","host":"%s","program":"forge-verify","facility":"user","severity":"notice","message":"%s","forge_distro":"siem-check","forge_owner":"siem-check","forge_request_id":"%s","forge_role":"siem-check","forge_target":"siem-check"}' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$host" "$line" "$reqid")

log "2/3 send a test event ($line)"
if ! { printf '%s\n' "$event"; sleep 2; } | tls -quiet -no_ign_eof >/dev/null 2>"$tmp/send.txt"; then
  sed 's/^/    /' "$tmp/send.txt" >&2
  die "could not send the test event"
fi

if [ -z "${SPLUNK_URL:-}" ] || [ -z "${SIEM_TOKEN:-}" ]; then
  warn "3/3 skipped: set SPLUNK_URL and SIEM_TOKEN to confirm it is searchable"
  log "search Splunk by hand: index=${SPLUNK_INDEX:-linux_hosts} \"$line\""
else
  need curl
  index="${SPLUNK_INDEX:-linux_hosts}"
  [[ "$index" =~ ^[A-Za-z0-9_*-]+$ ]] || die "bad SPLUNK_INDEX"
  log "3/3 search index=$index for the event (up to 3 minutes)"
  found=""
  for _ in $(seq 1 18); do
    # Token via a curl config on stdin, so it never appears in ps output.
    if printf 'header = "Authorization: Bearer %s"\n' "$SIEM_TOKEN" | curl -sS --fail --config - \
        ${SPLUNK_CA_FILE:+--cacert "$SPLUNK_CA_FILE"} \
        --data-urlencode "search=search index=$index earliest=-15m \"$line\" | head 1 | fields _raw" \
        --data-urlencode output_mode=json \
        "${SPLUNK_URL%/}/services/search/jobs/export" >"$tmp/search.json" 2>"$tmp/search.err"; then
      if grep -q "$nonce" "$tmp/search.json"; then found=1; break; fi
    else
      sed 's/^/    /' "$tmp/search.err" >&2
      die "Splunk search failed (check SPLUNK_URL, SIEM_TOKEN and its search rights on $index)"
    fi
    sleep 10
  done
  [ -n "$found" ] || die "event not found in index=$index after 3 minutes: check the input's index/sourcetype (deploy/splunk/README.md)"
  log "event found in Splunk: the image gate will find VM nonces the same way"
fi

if [ -n "${WRITE:-}" ]; then
  vars=infra/ansible/group_vars/all.yml
  awk -v h="$SIEM_HOST" -v p="$PORT" -v n="$NAME" '
    /^siem_host:/          { print "siem_host: \"" h "\""; next }
    /^siem_port:/          { print "siem_port: " p; next }
    /^siem_tls_peer_name:/ { if (n == h) print "siem_tls_peer_name: \"{{ siem_host }}\"   # name expected in the receiver'"'"'s certificate"; else print "siem_tls_peer_name: \"" n "\""; next }
    { print }' "$vars" >"$tmp/vars" && cat "$tmp/vars" >"$vars"
  log "wrote siem_host/siem_port/siem_tls_peer_name to $vars: commit it and rebuild images"
fi
log "SIEM receiver OK"
