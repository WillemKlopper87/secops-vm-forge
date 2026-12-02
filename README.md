# SecOps VM Forge

Go control plane for self-service, CIS L1-hardened Linux VMs with mandatory
CrowdStrike Falcon and SIEM telemetry, verified before handover.
Design rationale and feasibility review: [docs/design.md](docs/design.md).

```
forgectl / portal ──► forge-api ──► Temporal ──► forge-worker ──► OpenTofu ──► VM
                        │  OPA policy                │  gates: Falcon AID, SIEM nonce, OpenSCAP
                        ◄──── host callback ─────────┼──────────────── forge-agent (on VM)
```

## Layout

| Path | What |
|---|---|
| `cmd/forge-api` | REST API: catalog, preview, submit, status, approval, quarantine, lease, host callback, weekly compliance reports |
| `cmd/forge-worker` | Temporal worker (`FORGE_BACKEND=dryrun` runs everything with fakes) |
| `cmd/forgectl` | CLI: `validate`, `preview`, `apply -wait`, `status`, `approve`, `extend` |
| `cmd/forge-agent` | Static binary baked into golden images: signed bundle `pull`, `baseline`, `siem-meta`, `callback`, weekly compliance `scan` |
| `cmd/forge-bundle` | CI tool: `keygen`, `build` (deterministic tar.gz + Ed25519 signature), `verify` |
| `cmd/forge-scaffold` | Catalog assistant: model drafts a plan, policy checks it, Go renders the role, optional draft PR |
| `cmd/forge-imagereg` | Image factory CI tool: `tailor` (OpenSCAP tailoring + rule-ID verification), `gate`, `register` |
| `catalog/` | Approved distros, roles (+ Exceptions Register), compute profiles, modules; image registry seed |
| `internal/manifest` | `HardenedVMRequest` types, validation, resolution, Falcon tag sanitising |
| `internal/policy` | Embedded OPA (`rego/decision.rego`): approval tier + deny rules |
| `internal/workflow` | `ProvisionVM` (approval → commit → apply → callback → gates → handover) and `Lease` |
| `internal/activities` | All side effects, behind small interfaces |
| `internal/gates/{falcon,siem,oscap}` | Independent verification gates |
| `internal/bootstrap` | cloud-init user-data template (pull model, nonce proof) |
| `internal/callbacktoken` | HMAC, expiring, single-use host callback tokens |
| `internal/provision`, `internal/gitops`, `internal/artifacts`, `internal/store` | Backends (OpenTofu, Git, file store, in-memory store) |
| `internal/api` | Service layer (all authorization rules), JSON API, portal (`web/`), OIDC + sessions |
| `internal/store` | Memory and Postgres stores (requests, images, audit), embedded migrations |
| `internal/dryrun` | Fakes for local runs |
| `internal/integrations/*` | Falcon (OAuth2 REST), Splunk/Elastic, Vault SSH signer, webhook notifier |
| `internal/scaffold` | Plan schema, policy, deterministic role renderer, Ollama client, catalog/pin insertion |
| `internal/bundle` | Build/sign/verify/extract provisioning bundles (shared by CI and forge-agent) |
| `deploy/worker.example.yaml` | Real-backend worker config (secrets via env only) |
| `infra/` | Phase 1 image factory: Packer, Ansible roles, OpenSCAP tailoring, OpenTofu (see `infra/README.md`) |
| `scripts/`, `Makefile` | Image factory, bundle publish and catalog checks: `make check`, `make image`, `make bundle`, `make catalog-check` (no CI service required; see `infra/README.md`) |
| `deploy/control-plane/` | Control-plane host kit: Postgres + Temporal (compose), hardened systemd units, env templates, secrets helper, TLS proxy example, runbook |
| `deploy/systemd/` | Monthly image-factory timer for a build VM |
| `deploy/splunk/` | What to ask the Splunk admin, TLS input config, `make siem-check` |
| `.github/workflows/` | Optional, manual-only wrappers that call the same `make` targets |

## Run locally (dry run)

Needs the Go version in `go.mod` and the [Temporal CLI](https://docs.temporal.io/cli).

```sh
export FORGE_CALLBACK_KEY=$(openssl rand -hex 32)   # same value in every terminal
temporal server start-dev                            # terminal 1
FORGE_BACKEND=dryrun go run ./cmd/forge-worker       # terminal 2
FORGE_DEV_MODE=1 go run ./cmd/forge-api              # terminal 3

# terminal 4
go run ./cmd/forgectl validate -f examples/dev-ml-sandbox.yaml
FORGE_DEV_USER=dev@corp.io go run ./cmd/forgectl preview -f examples/dev-ml-sandbox.yaml
FORGE_DEV_USER=dev@corp.io go run ./cmd/forgectl apply -f examples/dev-ml-sandbox.yaml -wait

# Server role waits for a team lead (self-approval is refused):
FORGE_DEV_USER=ops@corp.io go run ./cmd/forgectl apply -f examples/srv-payments-worker.yaml
FORGE_DEV_USER=lead@corp.io FORGE_DEV_ROLES=approver go run ./cmd/forgectl approve <request-id>
```

Temporal's UI (http://localhost:8233) shows each request's full history.

## Tests

```sh
go test ./...
```

Covers validation, resolution and tag sanitising, policy tiers, Falcon gate
(incl. duplicate-AID detection), OpenSCAP exception handling, callback token
forgery/expiry/replay, API authz (self-approval, cross-user reads, unknown
fields), cloud-init rendering with hostile input, signed-bundle verification and
tar path traversal, and the workflow's happy path, rejection, callback timeout →
quarantine → destroy, and duplicate AID → quarantine.

## Not done yet (by phase)

**Phase 1 (written, not yet run against AWS)**
- Image factory is in `infra/` (see `infra/README.md`): fill the remaining
  `REPLACE`s (Falcon sensor, SIEM host, bundle and SSH CA public keys) and run
  it once per distro. Rocky SCAP content and several rule IDs are
  flagged VERIFY; the build checks them and fails loudly if wrong.

**Phase 2 (written, not yet run against AWS)**
- Real backends: Falcon, Splunk/Elastic, Vault SSH CA and webhook adapters
  (plain REST, tested against fake servers); OpenTofu-driven quarantine,
  release, stop/start and destroy; `FORGE_BACKEND=real` with
  `deploy/worker.example.yaml`.
- Provisioning bundle in `infra/ansible/provision` (owner account, server and
  developer overlays, 7 catalog roles), built and signed by `forge-bundle` via
  `make bundle`. Download checksums are pinned from the publishers (Node.js,
  Go, kubectl, Helm) and the Docker repo key fingerprint is checked; mirror
  the downloads internally before go-live.
- `forgectl ssh` / `POST /requests/{id}/ssh-cert` for 8-hour certificates.
- Not done: Microsoft Sentinel adapter (if that's your SIEM); forge-api and
  forge-worker must share `artifactDir` (same host or EFS) until artifacts
  move to object storage.

**Phase 3 (written; Postgres path not yet run against a real database)**
- Portal at `/` (server-rendered, strict CSP, no third-party assets): new
  request form with live manifest preview, request list, approvals queue,
  live pipeline (Server-Sent Events), quarantine/lease actions, fleet view,
  per-request audit trail.
- OIDC login (code + PKCE, signed session cookie, CSRF) and bearer ID tokens
  for `forgectl login` (device flow). Approvals are team-scoped via IdP groups.
- Postgres store + image registry + append-only audit table
  (`FORGE_DATABASE_URL`, migrations run at startup). The worker marks requests
  inactive when they end, freeing hostname and quota.
- Not done: ad-hoc CIS exceptions can only be requested via the API/CLI, not
  the portal form; fleet health (periodic Falcon/SIEM liveness) is Phase 4.

**Phase 4 (written; not yet run against Azure, vSphere or a real fleet)**
- Hosting targets: `azure-za-north` (Azure Compute Gallery images, NSG swap for
  quarantine) and `onprem-vsphere` (template clone, port-group swap, guestinfo
  user-data), next to AWS. Stop/start go through the ARM and vCenter REST APIs
  (`internal/integrations/azurevm`, `vspherevm`) because neither OpenTofu
  provider has power state.
- Workstation role: XFCE over xrdp bound to 127.0.0.1, reached only through the
  SSH certificate tunnel (`AllowTcpForwarding local`, EXC-WKS-001); CIS
  Workstation L1 remediation; idle sessions dropped after 15 minutes;
  `forge-rdp-password` issues a one-day RDP password.
- Every provisioned VM locks the cloud's default admin accounts (including
  Azure's mandatory `forgeadmin`) before handover.
- Fleet health: an hourly Temporal cron checks each handed-over, running VM
  for a Falcon check-in and a SIEM event in the last 30 minutes, stores the
  result, shows it on the fleet page and notifies SecOps only on changes.
  API outages skip hosts instead of flagging them.

**Phase 5 (written; not yet run against a live Ollama model)**
- Portal "Catalog" page: anyone can request a missing tool; catalog
  maintainers (IdP group `forge-catalog`) export the request as a spec and
  track it (open → scaffolded → added / rejected) with the PR link.
- `forge-scaffold new -spec <file> [-pr]`: a local Ollama model fills a small
  JSON *plan* (packages, downloads, links, a verify command) using structured
  output. It never writes Ansible. Policy blocks plain http, protected paths
  (Falcon, audit, SSH, sudo, logging, Forge), unversioned install dirs, shells
  or other binaries as the verify command, and anything that isn't a plain
  package name; untrusted download hosts and model notes become review
  warnings. Go renders the role from a fixed builtin-only template. Every
  checksum is `REPLACE` for a human to fill from the publisher. `-pr` opens a
  *draft* PR with a reviewer checklist.
- `forge-scaffold render`: re-render after editing the reviewed
  `forge-plan.json`; `go test ./infra` fails if a generated role is hand-edited.
- `make catalog-check`: tests + lint for catalog branches, and Molecule
  installs each changed module on Ubuntu 24.04 and Rocky 9 containers once its
  checksums are filled.

## Local accounts (`FORGE_AUTH=local`)

Until single sign-on is connected, Forge can run its own accounts. It needs
Postgres (`FORGE_DATABASE_URL`), `FORGE_SESSION_KEY` and `FORGE_EMAIL_DOMAINS`
(who may register, e.g. `corp.io`).

```sh
# first administrator (password on stdin, kept out of shell history)
FORGE_DATABASE_URL=... forge-api create-admin -email you@corp.io -name "Your Name" < pw.txt
```

- **Register, then approval.** People register at `/auth/register` with a work
  address. The account stays *pending* until an administrator approves it on
  `/admin/users` and gives it roles (`requester`, `approver`, `secops`,
  `catalog-maintainer`, `admin`) and teams. Forge does not verify email
  addresses, so check every registration with the person or their manager
  before approving.
- **Two-step sign-in** (TOTP, any authenticator app) is required for
  `approver`, `secops` and `admin`; the user sets it up at their next sign-in
  after getting the role. A code works once. Administrators can reset it.
- **Passwords**: at least 12 characters, argon2id hashed. Five wrong
  passwords or codes lock the account for 15 minutes (an administrator can
  unlock it); attempts are counted before the check, so parallel guesses
  cannot get past the limit, and changing the password uses the same limit.
  Wrong email, wrong password and locked accounts all get the same answer.
- **Sessions** live on the server (only a hash is stored): 8 hours at most
  (`FORGE_SESSION_TTL`), ended after 30 idle minutes (`FORGE_IDLE_TIMEOUT`),
  and every account change by an administrator, a password change or
  disabling signs the user out at once.
- **API tokens** for `forgectl` and integrations: create one on `/account`
  (7 to 90 days, at most 10 active, shown once) and set `FORGE_TOKEN`. A token
  acts with the user's current roles. Changing the password, being disabled
  or having two-step sign-in reset revokes all of the user's tokens; tokens
  cannot reach account or user pages.
- Every registration, approval, role change, sign-in, lockout, MFA
  enrolment and token change is in the audit log.
- Rotating `FORGE_SESSION_KEY` signs everyone out and makes all two-step
  enrolments invalid (the TOTP secrets are sealed with a key derived from it):
  reset them on `/admin/users` afterwards.

**Plan for SSO.** Accounts live in the `users` table keyed by email, with a
`source` column (`local` today, `oidc` later). When the IdP is connected, an
OIDC sign-in will match or create the user row (`source=oidc`, no password),
start the same server-side session and keep the same approval, disable and
token rules; roles can come from IdP groups or stay managed in Forge.
Existing local users keep their email, so requests and the audit trail carry
over. The current OIDC mode (`FORGE_AUTH=oidc`, below) keeps working as is.

## Identity provider setup (Phase 3)

Create two OIDC clients: a confidential **web** client (redirect URI
`https://<forge>/auth/callback`) and a public **forgectl** client with the
device authorization grant. Emit a `groups` claim; Forge maps groups by prefix:

| Group | Grants |
|---|---|
| `forge-team-<team>` | requester, member of `<team>` (first team alphabetically is the default) |
| `forge-approver-<team>` | approve `<team>`'s team-lead-tier requests |
| `forge-secops` | security reviews, quarantine decisions, full fleet view |
| `forge-users` | requester without a team |
| `forge-catalog` | catalog maintainer: export "missing tool" specs, set their status |

Users in no Forge group are refused at login, and so are addresses outside
`FORGE_OIDC_EMAIL_DOMAINS` (required, e.g. `corp.io`): Forge keys identities on
email, so only your own verified domains may sign in. Sessions last
`FORGE_SESSION_TTL` (default 1h, so group changes apply within the hour; the
IdP's single sign-on makes re-login silent), and logout revokes the session
on the server. See `cmd/forge-api/main.go` for all environment variables.

To look at the portal without Temporal or an IdP (seeded demo data):

```sh
FORGE_DEMO_ADDR=127.0.0.1:8099 FORGE_DEV_USER=you@corp.io go test ./internal/api -run TestDemoServer -timeout 0
```

## Security notes

- Dev mode trusts identity headers and only binds to loopback. Never deploy it.
  It also refuses non-loopback `Host` headers and cross-site writes, so a web
  page you visit cannot drive the local API.
- Callback tokens never enter workflow history; they are minted inside the
  activity from `FORGE_CALLBACK_KEY`. They are, however, in VM user-data,
  readable via instance metadata to anyone on the host until used (2 h TTL).
  The first callback is recorded by its body digest: an identical retry is
  accepted, a different callback is refused.
- Weekly compliance reports are authenticated by a secret the VM generates
  itself and keeps root-only (`/etc/forge/report.json`). Only its SHA-256
  travels, inside the callback body, which the body digest binds: replaying
  the callback (its token is readable from user-data for 2 h) cannot
  register another key. The secret is never in user-data or any response,
  and forge-api refuses it once the VM is inactive. Reports older than the
  stored one are refused, so an old pass cannot be replayed. A report is the
  VM's own account: root on the VM could fake it, so it is for visibility;
  the SIEM gets the same scan from the forwarder.
- The VM's Ansible run gets only server-controlled values
  (`/etc/forge/ansible-vars.json`); requester free text never reaches it.
- SSH certificates name one principal, `<user>@<request-id>`, which only that
  VM accepts.
- Lease extensions cannot reach further ahead than the approved lease;
  security-review VMs are extended by SecOps only.
- Gates do not trust the host's callback: Falcon and SIEM are queried
  independently, and the ARF is scored server-side against the role's
  Exceptions Register.
- VMs boot into a quarantine security group and only get normal access after
  every gate passes.
