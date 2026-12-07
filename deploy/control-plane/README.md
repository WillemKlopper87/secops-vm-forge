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

## Quick install (one script)

On a fresh VM (Ubuntu 22.04/24.04 or Rocky/RHEL/AlmaLinux 8/9, x86_64):

```sh
sudo git clone <repo> /opt/forge
sudo /opt/forge/deploy/install.sh --host forge.corp.io --admin-email you@corp.io
```

It asks for the administrator's password (or reads one line from
`--admin-password-file`) and then, in about ten minutes:

1. installs git, make, openssl, Docker Engine with compose (from Docker's
   repository, signing key fingerprint checked), Go, OpenTofu and Caddy
   (pinned versions, checksums checked);
2. creates the `forge` user, `/var/lib/forge` and `/etc/forge`, and builds
   the binaries into `/opt/forge/bin`;
3. generates the secrets and the Temporal certificates (existing ones are kept);
4. writes `/etc/forge/{forge,api,worker}.env` and `worker.yaml` from the
   examples, with the public address and local sign-in for `@<your domain>`;
5. starts Postgres and Temporal (Docker), forge-api and forge-worker
   (systemd), creates the administrator, and puts Caddy in front with TLS
   (a self-signed certificate unless you pass `--tls-cert`/`--tls-key`);
6. opens 443 in firewalld or ufw if one is active, checks
   `https://<host>/healthz`, and runs the readiness preflight.

A first install runs the **dryrun** backend: fake cloud, Falcon and Splunk,
in its own database (`forge_dryrun`) with the demo images, so you can sign
in and submit a request at once; it reaches "ready and handed over" in
about a minute. That proves Postgres, Temporal, both services and the
pipeline. When the team replies are in, fill in `/etc/forge/worker.yaml`,
add the secrets to `/etc/forge/secrets.env` (below), and switch:

```sh
sudo /opt/forge/deploy/install.sh --backend real --admin-email you@corp.io
```

That points both services at the real database (`forge`, with its own
accounts, so the administrator is created again) and the real backend.
Drop the dryrun database afterwards if you like
(`docker compose -f deploy/control-plane/compose.yaml exec postgres dropdb -U forge forge_dryrun`).

Running the script again is always safe: it keeps secrets, certificates and
settings you edited, rebuilds and restarts. To update: `cd /opt/forge &&
sudo git pull && sudo deploy/install.sh`. `deploy/install.sh --help` lists
the options; everything it does is logged to `/var/log/forge-install.log`
(secrets are never printed).

Still to do by hand after the script:

- move `/etc/forge/temporal-tls/ca.key` to your secret store and delete it from the host;
- install a certificate from your internal CA for the host name
  (`install.sh --tls-cert host.crt --tls-key host.key`): VMs cannot call
  back to a self-signed one;
- add the secrets from the team requests to `/etc/forge/secrets.env`:
  `VAULT_TOKEN`, `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`, `SIEM_TOKEN`
  (and `FORGE_OIDC_CLIENT_SECRET` once the IdP is connected), and set
  `VAULT_ADDR` in `api.env`.

## What the kit contains

| File | Goes to | What it is |
|---|---|---|
| `../install.sh` | run it | The one-step installer above |
| `compose.yaml` | `/opt/forge/deploy/control-plane/` | Postgres 16 and Temporal 1.26, loopback only; Temporal requires client certificates |
| `gen-secrets.sh` | run by install.sh | Generates callback key, session key, database password and URL into `/etc/forge/secrets.env` |
| `gen-temporal-certs.sh` | run by install.sh | Private CA plus server and client certificates for Temporal, in `/etc/forge/temporal-tls` |
| `forge.env.example` | `/etc/forge/forge.env` | Settings both services share |
| `api.env.example` | `/etc/forge/api.env` | Portal, sign-in (local accounts or OIDC), quota, Vault |
| `worker.env.example` | `/etc/forge/worker.env` | Backend mode and worker config path |
| `forge-api.service`, `forge-worker.service` | `/etc/systemd/system/` | Hardened units, run as user `forge` |
| `Caddyfile.example` | `/etc/caddy/Caddyfile` | TLS for the public name, callbacks included; certificate in `/etc/caddy/tls` |

## Host

4 vCPU, 8 GB RAM, 50 GB disk, in the corporate network. Inbound: 443 from
staff networks and from the VM subnets (callbacks). Outbound: the cloud
API, Falcon, Splunk (REST), Vault, the IdP and the Git host; during the
install also download.docker.com, go.dev, github.com (OpenTofu and Caddy
releases), the Go module proxy and Docker Hub (Postgres and Temporal
images), or internal mirrors of them.

## Manual install (what the script does)

```sh
# 1. User, directories, code, tools
sudo useradd --system --user-group --home-dir /var/lib/forge --create-home --shell /usr/sbin/nologin forge
sudo install -d -o forge -g forge -m 0750 /var/lib/forge/artifacts /var/lib/forge/tofu
sudo install -d -o root -g forge -m 0750 /etc/forge
sudo git clone <repo> /opt/forge && cd /opt/forge
sudo scripts/install-tofu.sh /usr/local/bin  # pinned OpenTofu, SHA-256 checked
make build                                   # bin/forge-api, bin/forge-worker, ...

# 2. Secrets and Temporal certificates (both keep existing values; never print secrets)
sudo deploy/control-plane/gen-secrets.sh
sudo deploy/control-plane/gen-temporal-certs.sh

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

# 6. TLS (certificate and key in /etc/caddy/tls, readable by group caddy)
sudo cp deploy/control-plane/Caddyfile.example /etc/caddy/Caddyfile   # set the host name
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

## Dry run by hand

`install.sh` sets this up on a first install (see above). By hand: create
the `forge_dryrun` database, point `FORGE_DATABASE_URL` in
`/etc/forge/secrets.env` at it, set `FORGE_BACKEND=dryrun` and
`FORGE_CALLBACK_URL=http://127.0.0.1:8080/api/v1/callback` in
`/etc/forge/worker.env`, load the demo images with
`forge-imagereg import -images catalog/images.yaml` (with that database URL
in the environment), and restart both services. The fake VM signals the
workflow directly, so the HTTPS callback route through Caddy is first used
by the first real VM.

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
- Updates: `cd /opt/forge && sudo git pull && sudo deploy/install.sh`
  (rebuilds and restarts; settings and secrets are kept).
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
