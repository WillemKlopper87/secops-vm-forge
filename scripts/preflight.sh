#!/usr/bin/env bash
# Readiness preflight: lists everything still missing before a UAT or
# production deployment, and (with `online`) checks Forge can reach the
# services it depends on. Changes nothing; never prints a secret value.
#
#   scripts/preflight.sh                      # repo + image factory + control plane
#   scripts/preflight.sh repo                 # one section (repo | factory | control-plane | online)
#   sudo scripts/preflight.sh control-plane online   # on the control-plane host
#
#   FORGE_ETC          control-plane settings directory (default /etc/forge)
#   IMAGE_FACTORY_ENV  image factory settings (default $FORGE_ETC/image-factory.env;
#                      variables already in the environment win)
#   REVIEW_WARN_DAYS   warn when a register entry's reviewBy is this close (default 60)
#
# Exit status: 0 when nothing failed (warnings allowed), 1 otherwise.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

FORGE_ETC="${FORGE_ETC:-/etc/forge}"
IMAGE_FACTORY_ENV="${IMAGE_FACTORY_ENV:-$FORGE_ETC/image-factory.env}"
REVIEW_WARN_DAYS="${REVIEW_WARN_DAYS:-60}"
VARS=infra/ansible/group_vars/all.yml
HCL=infra/packer/forge.pkr.hcl

npass=0 nwarn=0 nfail=0
pass() { npass=$((npass + 1)); printf '  PASS  %s\n' "$*"; }
skip() { printf '  SKIP  %s\n' "$*"; }
info() { printf '  INFO  %s\n' "$*"; }
fail() { nfail=$((nfail + 1)); printf '  FAIL  %s\n' "$*"; }
wrn()  { nwarn=$((nwarn + 1)); printf '  WARN  %s\n' "$*"; }
section() { printf '\n%s\n' "$*"; }

# envget FILE KEY: value of KEY=value in a systemd EnvironmentFile (last wins).
envget() {
  [ -r "$1" ] || return 0
  sed -n "s/^[[:space:]]*$2=//p" "$1" | tail -n 1 | sed 's/^"\(.*\)"$/\1/'
}

# gvar KEY or gvar MAP.SUB: a value from group_vars/all.yml, quotes removed.
gvar() {
  awk -v want="$1" '
    /^[a-z_]+:/ { top = $1; sub(":", "", top) }
    /^  [a-z0-9_.-]+:/ { s = $1; sub(":", "", s); k = top "." s }
    { key = ($0 ~ /^  /) ? k : top
      if (key == want) { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); sub(/[[:space:]]+#.*$/, "", v)
                         gsub(/^"|"$/, "", v); print v; exit } }' "$VARS"
}

# yget FILE SECTION KEY: "  key: value" under a top-level "section:" in a YAML file.
yget() {
  awk -v s="$2:" -v k="$3" '
    /^[^ #]/ { in_s = ($1 == s) }
    in_s && $1 == k ":" { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); sub(/[[:space:]]+#.*$/, "", v)
                          gsub(/^"|"$/, "", v); print v; exit }' "$1"
}

# placeholder VALUE: true when VALUE is empty or still an example value.
placeholder() {
  case "$1" in
    ""|*REPLACE*|*"<"*">"*|*internal.corp*|*corp.io*|*TBD*) return 0 ;;
  esac
  return 1
}

days_until() { # YYYY-MM-DD -> whole days from today (negative = past)
  local t now
  t=$(date -u -d "$1" +%s 2>/dev/null) || { echo ""; return; }
  now=$(date -u +%s)
  echo $(((t - now) / 86400))
}

# ---------------------------------------------------------------- repository
check_repo() {
  section "Repository (values baked into images and registers)"

  local k v bad=()
  for k in deb el8 el9; do
    v=$(gvar "falcon_sensor_url.$k")
    placeholder "$v" && bad+=("falcon_sensor_url.$k")
    v=$(gvar "falcon_sensor_sha256.$k")
    [[ "$v" =~ ^[0-9a-f]{64}$ ]] || bad+=("falcon_sensor_sha256.$k")
  done
  if [ "${#bad[@]}" -eq 0 ]; then
    pass "Falcon sensor URLs and SHA-256 pins set for deb, el8, el9"
  else
    fail "Falcon sensor not pinned in $VARS: ${bad[*]} (Endpoint team request)"
  fi

  v=$(gvar siem_host)
  if placeholder "$v"; then
    fail "siem_host not set in $VARS: run WRITE=1 make siem-check with the Splunk receiver details"
  else
    pass "siem_host is $v (port $(gvar siem_port))"
  fi

  local ca hclca
  ca=$(gvar forge_ssh_user_ca_pubkey)
  if [[ "$ca" =~ ^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa)\ [A-Za-z0-9+/=]+ ]]; then
    pass "SSH user CA public key set in $VARS"
  else
    fail "forge_ssh_user_ca_pubkey not set: run WRITE=1 make vault-ssh-ca (Vault team request)"
  fi
  hclca=$(awk '/^variable "ssh_user_ca_pubkey"/ { inv = 1 } inv && /default/ { v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); gsub(/"/, "", v); print v; exit } inv && /^}/ { exit }' "$HCL")
  if [ -z "$hclca" ] && [ -z "${PKR_VAR_ssh_user_ca_pubkey:-}" ]; then
    fail "Packer has no ssh_user_ca_pubkey default ($HCL): WRITE=1 make vault-ssh-ca sets it"
  elif [ -n "$hclca" ] && [ "$(echo "$hclca" | awk '{print $1, $2}')" != "$(echo "$ca" | awk '{print $1, $2}')" ]; then
    fail "SSH CA key in $HCL differs from $VARS: rerun WRITE=1 make vault-ssh-ca"
  else
    pass "Packer trusts the same SSH CA key"
  fi

  v=$(awk '/^variable "bundle_pubkey"/ { inv = 1 } inv && /default/ { v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); gsub(/"/, "", v); print v; exit }' "$HCL")
  if [[ "$v" =~ ^[A-Za-z0-9+/]{43}=$ ]] && [ "$v" = "$(gvar forge_bundle_pubkey)" ]; then
    pass "bundle signing public key set and identical in Packer and Ansible"
  else
    fail "bundle_pubkey in $HCL and forge_bundle_pubkey in $VARS must be the same base64 Ed25519 key"
  fi

  # Register entries: approver named, review date not passed.
  local id who rb d tbd=() expired=() soon=()
  while IFS=$'\t' read -r id who rb; do
    [ -n "$id" ] || continue
    placeholder "$who" && tbd+=("$id")
    if [ -n "$rb" ]; then
      d=$(days_until "$rb")
      if [ -n "$d" ] && [ "$d" -lt 0 ]; then expired+=("$id($rb)")
      elif [ -n "$d" ] && [ "$d" -le "$REVIEW_WARN_DAYS" ]; then soon+=("$id($rb)"); fi
    fi
  done < <(awk '
    # imageExceptions and imageAdditions carry approvedBy/reviewBy; role
    # standingExceptions are approved with their overlay version instead.
    /^[^ #]/ { if (id != "") print id "\t" who "\t" rb; id = ""
               reg = ($1 == "imageExceptions:" || $1 == "imageAdditions:") }
    reg && /^  - id: / { if (id != "") print id "\t" who "\t" rb; id = $3; who = ""; rb = "" }
    reg && /^    approvedBy:/ { who = $2 }
    reg && /^    reviewBy:/   { rb = $2; gsub(/"/, "", rb) }
    END { if (id != "") print id "\t" who "\t" rb }' "$CATALOG")
  if [ "${#tbd[@]}" -gt 0 ]; then
    fail "register entries without an approver in $CATALOG: ${tbd[*]} (security architecture sign-off)"
  else
    pass "every exception and addition names its approver"
  fi
  [ "${#expired[@]}" -eq 0 ] || fail "register entries past their reviewBy date: ${expired[*]}"
  [ "${#soon[@]}" -eq 0 ] || wrn "register entries due for review within $REVIEW_WARN_DAYS days: ${soon[*]}"
  [ "${#expired[@]}" -gt 0 ] || [ "${#soon[@]}" -gt 0 ] || pass "no register review date due in the next $REVIEW_WARN_DAYS days"
}

# ------------------------------------------------------------- image factory
fval() { # environment first, then the image factory env file
  if [ -n "${!1:-}" ]; then printf '%s' "${!1}"; else envget "$IMAGE_FACTORY_ENV" "$1"; fi
}

check_factory() {
  section "Image factory (scripts/image-build.sh settings)"
  if [ -r "$IMAGE_FACTORY_ENV" ]; then
    info "reading $IMAGE_FACTORY_ENV (environment variables win)"
  else
    info "no readable $IMAGE_FACTORY_ENV: checking the current environment only"
  fi

  local v
  v=$(fval FALCON_CID)
  if [[ "$v" =~ ^[0-9A-Fa-f]{32}-[0-9A-Fa-f]{2}$ ]]; then
    pass "FALCON_CID set"
  else
    fail "FALCON_CID missing or not in the form <32 hex>-<2 hex> (Falcon console, Endpoint team)"
  fi

  local pem tmp
  pem=$(fval SIEM_CA_PEM_FILE)
  tmp=$(mktemp)
  if [ -n "$pem" ] && [ -r "$pem" ]; then cat "$pem" >"$tmp"
  elif [ -n "${SIEM_CA_PEM:-}" ]; then printf '%s\n' "$SIEM_CA_PEM" >"$tmp"; fi
  if ! grep -q 'BEGIN CERTIFICATE' "$tmp"; then
    fail "SIEM CA certificate missing: set SIEM_CA_PEM_FILE to the CA that signed the Splunk receiver certificate"
  elif ! command -v openssl >/dev/null 2>&1; then
    wrn "SIEM CA present, but openssl is not installed to check its expiry"
  elif ! openssl x509 -in "$tmp" -noout -checkend 0 >/dev/null 2>&1; then
    fail "SIEM CA certificate has expired"
  elif ! openssl x509 -in "$tmp" -noout -checkend $((90 * 86400)) >/dev/null 2>&1; then
    wrn "SIEM CA certificate expires within 90 days ($(openssl x509 -in "$tmp" -noout -enddate | cut -d= -f2))"
  else
    pass "SIEM CA certificate valid for at least 90 days"
  fi
  rm -f "$tmp"

  v=$(fval PKR_VAR_ssh_allowed_cidrs)
  if [[ "$v" =~ ^\[.*[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+.*\]$ ]]; then
    pass "build SSH CIDRs set ($v)"
  else
    fail "PKR_VAR_ssh_allowed_cidrs must be a JSON list of the Packer runner networks, e.g. [\"10.20.0.0/24\"]"
  fi

  local p vars n missing any=""
  for p in aws azure vsphere; do
    case "$p" in
      aws)     vars="PKR_VAR_region PKR_VAR_subnet_id PKR_VAR_security_group_id" ;;
      azure)   vars="PKR_VAR_azure_subscription_id PKR_VAR_azure_build_resource_group PKR_VAR_azure_gallery_resource_group PKR_VAR_azure_gallery_name" ;;
      vsphere) vars="VSPHERE_SERVER VSPHERE_USER VSPHERE_PASSWORD PKR_VAR_vsphere_datacenter PKR_VAR_vsphere_cluster PKR_VAR_vsphere_template_folder" ;;
    esac
    n=0 missing=()
    for v in $vars; do
      if [ -n "$(fval "$v")" ]; then n=$((n + 1)); else missing+=("$v"); fi
    done
    # PKR_VAR_region has a default in the example file; it alone is not "configured".
    if [ "${#missing[@]}" -eq 0 ]; then pass "$p build settings complete"; any=1
    elif [ "$n" -eq 0 ] || { [ "$p" = aws ] && [ "$n" -eq 1 ] && [ -n "$(fval PKR_VAR_region)" ]; }; then info "$p builds not configured"
    else fail "$p build settings incomplete: ${missing[*]}"; fi
  done
  [ -n "$any" ] || fail "no provider has complete build settings: images cannot be built (Cloud / VM hosting team requests)"

  if grep -q 'rhel' "$BUILDS_FILE" 2>/dev/null; then
    info "RHEL builds need a Red Hat subscription on the build image (see infra/README.md)"
  fi
}

# ------------------------------------------------------------- control plane
check_control_plane() {
  section "Control plane ($FORGE_ETC)"
  if [ ! -d "$FORGE_ETC" ]; then
    skip "$FORGE_ETC does not exist: run this on the control-plane host (or set FORGE_ETC)"
    return
  fi

  local f mode ok=1
  for f in forge.env api.env worker.env secrets.env worker.yaml; do
    if [ ! -e "$FORGE_ETC/$f" ]; then fail "$FORGE_ETC/$f missing (deploy/control-plane/README.md, Install step 3)"; ok=""; continue; fi
    if [ ! -r "$FORGE_ETC/$f" ]; then fail "$FORGE_ETC/$f not readable: run with sudo"; ok=""; continue; fi
    mode=$(stat -c %a "$FORGE_ETC/$f" 2>/dev/null || echo "")
    if [ -n "$mode" ] && [ "${mode: -1}" != 0 ]; then fail "$FORGE_ETC/$f is readable by everyone (mode $mode): chmod 0640"; fi
  done
  [ -n "$ok" ] && pass "settings files present and readable"

  local api="$FORGE_ETC/api.env" sec="$FORGE_ETC/secrets.env" auth v k missing=()
  auth=$(envget "$api" FORGE_AUTH); auth="${auth:-oidc}"
  v=$(envget "$api" FORGE_PUBLIC_URL)
  case "$v" in
    https://*) if placeholder "$v"; then fail "FORGE_PUBLIC_URL is still the example ($v)"; else pass "FORGE_PUBLIC_URL is $v"; fi ;;
    *) fail "FORGE_PUBLIC_URL must be the https:// address people and VMs use" ;;
  esac
  if [ "$auth" = local ]; then
    v=$(envget "$api" FORGE_EMAIL_DOMAINS)
    if placeholder "$v"; then fail "FORGE_AUTH=local: FORGE_EMAIL_DOMAINS still the example ($v)"
    else pass "local sign-in limited to $v"; fi
    wrn "sign-in uses local accounts: fine for UAT; production needs the IdP (FORGE_AUTH=oidc)"
  else
    for k in FORGE_OIDC_ISSUER FORGE_OIDC_CLIENT_ID FORGE_OIDC_CLI_CLIENT_ID FORGE_OIDC_EMAIL_DOMAINS; do
      placeholder "$(envget "$api" "$k")" && missing+=("$k")
    done
    [ -n "$(envget "$sec" FORGE_OIDC_CLIENT_SECRET)" ] || missing+=("FORGE_OIDC_CLIENT_SECRET (secrets.env)")
    if [ "${#missing[@]}" -eq 0 ]; then pass "OIDC sign-in configured"
    else fail "OIDC sign-in not configured: ${missing[*]} (Identity team request, or FORGE_AUTH=local for the pilot)"; fi
  fi
  v=$(envget "$api" VAULT_ADDR)
  if placeholder "$v"; then fail "VAULT_ADDR in api.env still the example"; else pass "VAULT_ADDR is $v"; fi

  missing=()
  for k in FORGE_DATABASE_URL FORGE_SESSION_KEY FORGE_CALLBACK_KEY VAULT_TOKEN FALCON_CLIENT_ID FALCON_CLIENT_SECRET SIEM_TOKEN; do
    [ -n "$(envget "$sec" "$k")" ] || missing+=("$k")
  done
  if [ "${#missing[@]}" -eq 0 ]; then pass "secrets.env has every required secret (values not shown)"
  else fail "secrets.env missing: ${missing[*]}"; fi

  v=$(envget "$FORGE_ETC/worker.env" FORGE_BACKEND)
  case "${v:-real}" in
    real)   pass "worker backend is real" ;;
    dryrun) wrn "worker backend is dryrun: switch to real before UAT" ;;
    *)      fail "FORGE_BACKEND must be real or dryrun (is $v)" ;;
  esac

  local wy="$FORGE_ETC/worker.yaml" lines
  lines=$(grep -nE 'REPLACE|internal\.corp|0123456789abcdef0|sg-0aaaa|sg-0bbbb|111111111111|00000000-0000-0000-0000-000000000000' "$wy" 2>/dev/null | cut -d: -f1 | paste -sd, - || true)
  if [ -n "$lines" ]; then fail "worker.yaml still has example values on lines $lines (bundle commit, targets, URLs)"
  else pass "worker.yaml has no example values left"; fi

  if [ -e "$FORGE_ETC/temporal-tls/ca.key" ]; then
    wrn "$FORGE_ETC/temporal-tls/ca.key is still on the host: move it to the secret store"
  else
    pass "Temporal CA private key not on the host"
  fi
}

# ---------------------------------------------------------------- reachability
# Secrets are passed to curl through a config on stdin, never on the command line.
curl_q() { curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null || echo 000; }

check_online() {
  section "Reachability (online)"
  need curl openssl
  local sec="$FORGE_ETC/secrets.env" api="$FORGE_ETC/api.env" wy="$FORGE_ETC/worker.yaml"
  local tok v code url mount role

  # Vault: health, and the CA key it serves matches the one baked into images.
  url=$(envget "$api" VAULT_ADDR); [ -n "$url" ] || url=$(yget "$wy" vault addr 2>/dev/null || true); url="${url:-${VAULT_ADDR:-}}"
  mount=$(envget "$api" VAULT_SSH_MOUNT); mount="${mount:-ssh-client-signer}"
  role=$(envget "$api" VAULT_SSH_ROLE); role="${role:-forge-user}"
  if placeholder "$url"; then
    skip "Vault: no VAULT_ADDR"
  else
    code=$(curl_q "${url%/}/v1/sys/health")
    case "$code" in
      200|429|473) pass "Vault reachable and unsealed ($url)" ;;
      000) fail "Vault not reachable at $url" ;;
      *)   fail "Vault health returned HTTP $code (sealed or standby problem)" ;;
    esac
    v=$(curl -sS --max-time 15 "${url%/}/v1/$mount/public_key" 2>/dev/null | tr -d '\r\n' || true)
    if [ -z "$v" ]; then fail "Vault serves no SSH CA key at $mount/public_key (run make vault-ssh-ca as a Vault admin)"
    elif [ "$(echo "$v" | awk '{print $1, $2}')" = "$(gvar forge_ssh_user_ca_pubkey | awk '{print $1, $2}')" ]; then pass "Vault SSH CA key matches the key in the images"
    else fail "Vault SSH CA key differs from forge_ssh_user_ca_pubkey: images would not trust Forge certificates"; fi
    tok=$(envget "$sec" VAULT_TOKEN); tok="${tok:-${VAULT_TOKEN:-}}"
    if [ -n "$tok" ]; then
      v=$(printf 'header = "X-Vault-Token: %s"\n' "$tok" | curl -sS --max-time 15 --config - \
            -X POST --data "{\"paths\":[\"$mount/sign/$role\"]}" "${url%/}/v1/sys/capabilities-self" 2>/dev/null || true)
      if echo "$v" | grep -q '"update"'; then pass "Vault token may sign with $mount/roles/$role"
      else fail "Vault token cannot sign with $mount/sign/$role (attach policy forge-ssh-signer)"; fi
    else
      skip "Vault token check: no VAULT_TOKEN"
    fi
  fi

  # Identity provider discovery.
  if [ "$(envget "$api" FORGE_AUTH)" = local ]; then
    skip "IdP: local sign-in"
  else
    url=$(envget "$api" FORGE_OIDC_ISSUER)
    if placeholder "$url"; then skip "IdP: no FORGE_OIDC_ISSUER"
    else
      v=$(curl -sS --max-time 15 "${url%/}/.well-known/openid-configuration" 2>/dev/null || true)
      if echo "$v" | grep -q "\"issuer\":\"${url%/}"; then pass "IdP discovery document found for $url"
      else fail "IdP discovery failed for $url"; fi
    fi
  fi

  # Falcon API credentials and sensor downloads.
  url=$(yget "$wy" falcon baseUrl 2>/dev/null || true)
  local cid csec
  cid=$(envget "$sec" FALCON_CLIENT_ID); csec=$(envget "$sec" FALCON_CLIENT_SECRET)
  if [ -z "$url" ] || [ -z "$cid" ] || [ -z "$csec" ]; then
    skip "Falcon API: needs falcon.baseUrl in worker.yaml and FALCON_CLIENT_ID/SECRET in secrets.env"
  else
    code=$(printf 'data-urlencode = "client_id=%s"\ndata-urlencode = "client_secret=%s"\n' "$cid" "$csec" \
             | curl -sS --max-time 15 --config - -o /dev/null -w '%{http_code}' "${url%/}/oauth2/token" 2>/dev/null || echo 000)
    case "$code" in
      200|201) pass "Falcon API accepts the client credentials ($url)" ;;
      000)     fail "Falcon API not reachable at $url" ;;
      *)       fail "Falcon API refused the client credentials (HTTP $code)" ;;
    esac
  fi
  local k
  for k in deb el8 el9; do
    url=$(gvar "falcon_sensor_url.$k")
    placeholder "$url" && continue
    code=$(curl_q -I -L "$url")
    case "$code" in 200) pass "Falcon $k sensor downloadable" ;; *) fail "Falcon $k sensor URL returned HTTP $code" ;; esac
  done

  # Splunk: syslog-over-TLS receiver as the images see it, then the REST API the gate uses.
  local host port name pem tmp
  host=$(gvar siem_host); port=$(gvar siem_port); name=$(gvar siem_tls_peer_name)
  case "$name" in *"{{"*) name="$host" ;; esac
  pem=$(fval SIEM_CA_PEM_FILE)
  if placeholder "$host" || [ -z "$pem" ] || [ ! -r "$pem" ]; then
    skip "Splunk receiver: needs siem_host and a readable SIEM_CA_PEM_FILE"
  elif openssl s_client -connect "$host:$port" -servername "$name" -verify_hostname "$name" \
         -CAfile "$pem" -verify_return_error -brief </dev/null >/dev/null 2>&1; then
    pass "Splunk receiver $host:$port presents a valid certificate for $name"
  else
    fail "TLS to Splunk receiver $host:$port failed (run make siem-check for details)"
  fi
  url=$(yget "$wy" siem url 2>/dev/null || true)
  tok=$(envget "$sec" SIEM_TOKEN)
  if placeholder "$url" || [ -z "$tok" ]; then
    skip "Splunk REST API: needs siem.url in worker.yaml and SIEM_TOKEN"
  else
    code=$(printf 'header = "Authorization: Bearer %s"\n' "$tok" | curl -sS --max-time 15 --config - \
             -o /dev/null -w '%{http_code}' "${url%/}/services/server/info" 2>/dev/null || echo 000)
    case "$code" in
      200) pass "Splunk REST API accepts SIEM_TOKEN ($url)" ;;
      000) fail "Splunk REST API not reachable at $url" ;;
      *)   fail "Splunk REST API refused SIEM_TOKEN (HTTP $code)" ;;
    esac
  fi

  # Control-plane services on this host.
  v=$(envget "$FORGE_ETC/forge.env" TEMPORAL_ADDRESS); v="${v:-127.0.0.1:7233}"
  if timeout 5 bash -c "exec 3<>/dev/tcp/${v%:*}/${v##*:}" 2>/dev/null; then pass "Temporal listening on $v"
  else fail "Temporal not listening on $v (docker compose up -d)"; fi
  url=$(envget "$api" FORGE_PUBLIC_URL)
  if placeholder "$url"; then skip "portal: no FORGE_PUBLIC_URL"
  elif [ "$(curl -sS --max-time 15 "${url%/}/healthz" 2>/dev/null || true)" = ok ]; then pass "portal answers at $url"
  else fail "portal not answering at ${url%/}/healthz (forge-api, Caddy, DNS or certificate)"; fi
}

# ---------------------------------------------------------------------- main
sections=("$@")
[ "${#sections[@]}" -gt 0 ] || sections=(repo factory control-plane)
for s in "${sections[@]}"; do
  case "$s" in
    repo)          check_repo ;;
    factory)       check_factory ;;
    control-plane) check_control_plane ;;
    online)        check_online ;;
    *) die "unknown section $s (repo | factory | control-plane | online)" ;;
  esac
done

printf '\n%d passed, %d warnings, %d failed\n' "$npass" "$nwarn" "$nfail"
if [ "$nfail" -gt 0 ]; then
  printf 'Not ready: fix the FAIL lines (each names who or what provides the value).\n'
  exit 1
fi
printf 'Ready as far as these checks go. Still manual: exception sign-off evidence, a real image build (make image) and the UAT run.\n'
