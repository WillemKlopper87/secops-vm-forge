# Control plane deployment (one host)

Runs the Forge control plane for the pilot on one Linux host in the
corporate network: Postgres and Temporal in Docker, forge-api and
forge-worker as systemd services, and Caddy in front for TLS.

```
 people, forgectl ──HTTPS──┐
 VMs (callbacks) ──HTTPS───┤
                      Caddy :443 ──► forge-api 127.0.0.1:8080 ──┐
                                     forge-worker ─────────────┤
                                                   Temporal 127.0.0.1:7233 (mutual TLS)
                                                   Postgres 127.0.0.1:5432
```

| File | Goes to | What it is |
|---|---|---|
| `compose.yaml` | `/opt/forge/deploy/control-plane/` | Postgres 16 and Temporal 1.26, loopback only; Temporal requires client certificates |
| `gen-secrets.sh` | run once | Generates callback key, session key, database password and URL into `/etc/forge/secrets.env` |
| `gen-temporal-certs.sh` | run once | Private CA plus server and client certificates for Temporal, in `/etc/forge/temporal-tls` |
| `forge.env.example` | `/etc/forge/forge.env` | Settings both services share |
| `api.env.example` | `/etc/forge/api.env` | Portal, sign-in (local accounts or OIDC), quota, Vault |
| `worker.env.example` | `/etc/forge/worker.env` | Backend mode and worker config path |
| `forge-api.service`, `forge-worker.service` | `/etc/systemd/system/` | Hardened units, run as user `forge` |
| `Caddyfile.example` | `/etc/caddy/Caddyfile` | TLS for the public name, callbacks included |

## Host

Linux (Ubuntu 24.04 or Rocky 9), 4 vCPU, 8 GB RAM, 50 GB disk, in the
corporate network. Inbound: 443 from staff networks and from the VM subnets
(callbacks). Outbound: the cloud API, Falcon, Splunk (REST), Vault, the
IdP and the Git host. Installed: Docker with the compose plugin, Caddy,
OpenTofu, git and openssl. Install OpenTofu with
`sudo scripts/install-tofu.sh /usr/local/bin` from the checkout: it installs
the pinned version the modules are tested with, after checking its SHA-256.

## Install

```sh
# 1. User, directories, code
sudo useradd --system --home-dir /var/lib/forge --create-home --shell /usr/sbin/nologin forge
sudo install -d -o forge -g forge -m 0750 /var/lib/forge/artifacts /var/lib/forge/tofu
sudo install -d -o root -g forge -m 0750 /etc/forge
sudo git clone <repo> /opt/forge && cd /opt/forge
make build                                   # bin/forge-api, bin/forge-worker, ...

# 2. Secrets and Temporal certificates (both keep existing values; never print secrets)
sudo deploy/control-plane/gen-secrets.sh
sudo deploy/control-plane/gen-temporal-certs.sh
#    then move /etc/forge/temporal-tls/ca.key to your secret store and delete it from the host
#    then add the secrets from the team requests to /etc/forge/secrets.env:
#    FORGE_OIDC_CLIENT_SECRET, VAULT_TOKEN, FALCON_CLIENT_ID, FALCON_CLIENT_SECRET, SIEM_TOKEN

# 3. Settings
for f in forge api worker; do
  sudo install -o root -g forge -m 0640 deploy/control-plane/$f.env.example /etc/forge/$f.env
done
sudo install -o root -g forge -m 0640 deploy/worker.example.yaml /etc/forge/worker.yaml
sudoedit /etc/forge/api.env /etc/forge/worker.yaml   # fill in from the team replies

# 4. Database and Temporal
sudo docker compose --env-file /etc/forge/secrets.env -f deploy/control-plane/compose.yaml up -d

# 5. Services
sudo cp deploy/control-plane/forge-*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now forge-worker forge-api

# 6. TLS
sudo cp deploy/control-plane/Caddyfile.example /etc/caddy/Caddyfile   # set host name and cert paths
sudo systemctl reload caddy
```

### Sign-in for the pilot: local accounts

Until the IdP is connected (decision 14), the portal uses Forge's own accounts. In
`/etc/forge/api.env` set:

```sh
FORGE_AUTH=local
FORGE_EMAIL_DOMAINS=corp.io        # only these addresses may register
# FORGE_IDLE_TIMEOUT=30m           # optional; sessions last 8 h, idle ones end sooner
```

Then create the first administrator (password on stdin, so it stays out of shell history):

```sh
# FORGE_DATABASE_URL is the value gen-secrets.sh wrote to /etc/forge/secrets.env
sudo -u forge FORGE_DATABASE_URL='postgres://...' /opt/forge/bin/forge-api create-admin -email you@corp.io -name "Your Name" < pw.txt
```

Everyone else registers at `/auth/register`; an administrator approves them on `/admin/users`.
Approvers, SecOps and administrators must enrol TOTP. See the repository README for the details.

## Check readiness

`scripts/preflight.sh` lists what is still missing and changes nothing. It
checks the repo values baked into images (Falcon sensor pins, `siem_host`,
the SSH CA key, register approvers), the image factory settings, and this
host's `/etc/forge` files (example values left, secrets present by name,
file modes). Add `online` to test the connections: Vault and its signing
policy, the IdP, the Falcon API and sensor downloads, the Splunk receiver
and REST API, Temporal and the portal's `/healthz`. Secret values are never
printed. Every FAIL line says who or what provides the missing value.

```sh
sudo make preflight SECTIONS="repo control-plane online"
```

Run it before the dry run, again before switching to `FORGE_BACKEND=real`,
and before UAT starts.

## Check it in dry-run first

Before connecting real systems, run one request with fake cloud, Falcon and
Splunk results, against a throwaway database so the demo images never reach
the real registry:

```sh
cd /opt/forge
sudo docker compose -f deploy/control-plane/compose.yaml exec postgres createdb -U forge forge_dryrun
# In /etc/forge/secrets.env, point FORGE_DATABASE_URL at .../forge_dryrun for now;
# in /etc/forge/worker.env set FORGE_BACKEND=dryrun and
# FORGE_CALLBACK_URL=http://127.0.0.1:8080/api/v1/callback
sudo -u forge env $(sudo cat /etc/forge/secrets.env | xargs) bin/forge-imagereg import -images catalog/images.yaml
sudo systemctl restart forge-worker forge-api
# Submit a request from the portal or forgectl: it should reach "ready and handed over" in about a minute.
```

That proves Postgres, Temporal, both services and the whole pipeline. The
fake VM signals the workflow directly, so the HTTPS callback route through
Caddy is first used by the first real VM. Afterwards, set
`FORGE_DATABASE_URL` back to `.../forge`, set `FORGE_BACKEND=real`, drop the
throwaway database (`dropdb -U forge forge_dryrun`) and restart both services.

## Image registry

With a database, forge-api offers only images registered in Postgres. The
image factory writes there directly when it has `FORGE_DATABASE_URL`. If it
wrote `catalog/images.yaml` instead (and the change was reviewed), load it
with `forge-imagereg import -images catalog/images.yaml`; entries already
registered are skipped. Never import the repository's seed file into the
real database: its image IDs are placeholders.

## Operate

- Logs: `journalctl -u forge-api -u forge-worker`; `docker compose logs` for the databases.
- Backups: `docker compose exec postgres pg_dumpall -U forge` daily (Forge
  requests, audit events, Temporal history); test a restore during the pilot.
- Updates: `git pull`, `make build`, `systemctl restart forge-worker forge-api`.
  Running workflows continue across restarts (Temporal).
- Temporal certificates last 2 years. To renew, move the old files aside,
  put `ca.key` back, run `gen-temporal-certs.sh`, then restart the compose
  stack and both services.
- Keys: rotating `FORGE_CALLBACK_KEY` invalidates callbacks of VMs being
  built at that moment; rotating `FORGE_SESSION_KEY` signs everyone out and,
  with local accounts, also invalidates every TOTP enrolment (the secrets are
  encrypted with it), so users must enrol again.

## Why Temporal needs certificates

Temporal has no login of its own: any client that can connect may signal a
workflow, which in Forge means approving a request or releasing a
quarantined VM. Its port is bound to loopback, and on top of that the
server requires a client certificate from the Forge CA. forge-api and
forge-worker each have their own; a service with only part of the TLS
settings refuses to start rather than fall back to plaintext, and one with
none logs a warning.

One host means no high availability: while it is down no new requests are
accepted, and running VMs are unaffected. With OIDC, session revocations are
kept in memory, so a forge-api restart forgets them (sessions still expire
within `FORGE_SESSION_TTL`). Local-account sessions live in Postgres and
survive restarts.
