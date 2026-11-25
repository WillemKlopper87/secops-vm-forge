#!/bin/sh
# Set up the Vault SSH user CA that Forge signs owner certificates with, and
# print its public key (the value images trust as forge_ssh_user_ca_pubkey).
#
#   VAULT_ADDR=https://vault.internal:8200 vault login -method=oidc   # as a Vault admin
#   scripts/vault-ssh-ca.sh            # configure + print the CA public key
#   WRITE=1 scripts/vault-ssh-ca.sh    # ...and write it into the repo config
#
# Idempotent: an existing mount, CA key, role and policy are kept (the CA key
# is never regenerated; rotating it means rebuilding every image).
#
#   VAULT_SSH_MOUNT  default ssh-client-signer   (worker: vault.mount, API: VAULT_SSH_MOUNT)
#   VAULT_SSH_ROLE   default forge-user          (worker: vault.role,  API: VAULT_SSH_ROLE)
#   CERT_TTL         default 8h
#
# The CA private key is generated inside Vault and never leaves it. The
# policy written here (forge-ssh-signer) only allows signing with this role;
# attach it to the AppRole / token the Forge worker and API use.
set -eu

MOUNT="${VAULT_SSH_MOUNT:-ssh-client-signer}"
ROLE="${VAULT_SSH_ROLE:-forge-user}"
TTL="${CERT_TTL:-8h}"
POLICY=forge-ssh-signer
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

command -v vault >/dev/null 2>&1 || { echo "error: vault CLI not installed" >&2; exit 1; }
[ -n "${VAULT_ADDR:-}" ] || { echo "error: set VAULT_ADDR and log in (vault login) first" >&2; exit 1; }
vault token lookup >/dev/null 2>&1 || { echo "error: not logged in to $VAULT_ADDR (vault login)" >&2; exit 1; }

log() { printf '==> %s\n' "$*" >&2; }

if vault secrets list -format=json | grep -q "\"$MOUNT/\""; then
  log "secrets engine $MOUNT/ already enabled"
else
  log "enable ssh secrets engine at $MOUNT/"
  vault secrets enable -path="$MOUNT" -description="Forge SSH user CA" ssh >/dev/null
fi

if vault read -field=public_key "$MOUNT/config/ca" >/dev/null 2>&1; then
  log "CA key already exists in $MOUNT/ (kept)"
else
  log "generate Ed25519 CA key inside Vault"
  vault write "$MOUNT/config/ca" generate_signing_key=true key_type=ssh-ed25519 >/dev/null
fi

# Forge requests exactly one principal per certificate (the owner's VM
# username); hosts only accept principals listed in
# /etc/ssh/auth_principals/<user>, so allowed_users="*" does not widen access.
log "write role $MOUNT/roles/$ROLE (user certs, ttl $TTL)"
# JSON body: default_extensions must be a map, which key=value args can't express.
vault write "$MOUNT/roles/$ROLE" - >/dev/null <<EOF
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allow_host_certificates": false,
  "allowed_users": "*",
  "allow_user_key_ids": false,
  "allowed_extensions": "permit-pty,permit-port-forwarding",
  "default_extensions": {"permit-pty": ""},
  "allowed_critical_options": "",
  "ttl": "$TTL",
  "max_ttl": "$TTL"
}
EOF

log "write policy $POLICY (sign with $ROLE only)"
vault policy write "$POLICY" - >/dev/null <<EOF
# Forge worker / API: sign user certificates with the $ROLE role, nothing else.
path "$MOUNT/sign/$ROLE" {
  capabilities = ["update"]
}
EOF

PUB="$(vault read -field=public_key "$MOUNT/config/ca" | tr -d '\r\n')"
case "$PUB" in
  ssh-ed25519\ *|ecdsa-sha2-nistp256\ *|ssh-rsa\ *) ;;
  *) echo "error: unexpected CA public key from Vault" >&2; exit 1 ;;
esac
# Name the key so it is recognisable in /etc/ssh/forge_user_ca.pub.
case "$PUB" in *\ *\ *) ;; *) PUB="$PUB forge-vault-ssh-ca" ;; esac

if [ -n "${WRITE:-}" ]; then
  vars="$ROOT/infra/ansible/group_vars/all.yml"
  hcl="$ROOT/infra/packer/forge.pkr.hcl"
  tmp="$(mktemp)"
  awk -v k="$PUB" '/^forge_ssh_user_ca_pubkey:/ { print "forge_ssh_user_ca_pubkey: \"" k "\""; next } { print }' "$vars" >"$tmp" && cat "$tmp" >"$vars"
  awk -v k="$PUB" '
    /^variable "ssh_user_ca_pubkey"/ { inv = 1 }
    inv && /^[[:space:]]*default[[:space:]]*=/ { next }
    inv && /^}/ { print "  default     = \"" k "\""; inv = 0 }
    { print }' "$hcl" >"$tmp" && cat "$tmp" >"$hcl"
  rm -f "$tmp"
  log "wrote the CA public key to infra/ansible/group_vars/all.yml and infra/packer/forge.pkr.hcl"
fi

printf '%s\n' "$PUB"
log "attach policy $POLICY to the Forge worker/API Vault identity, then rebuild images (make image)"
