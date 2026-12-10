# SecOps VM Forge — Review & Go Solution Design

Reviewed: *Technical Proposal — Self-Service Hardened Linux VM Provisioning Pipeline* (4 pp.) and the
`secops_vm_forge_hardened_linux_provisioning_portal.html` mock (3 tabs: Provision VM, Pipeline & Active VMs,
Ollama Module Studio).

## 0. Status (2 December 2026)

All five phases in section 7 are built in this repository and tested end to end in dry-run mode
(fake cloud, Falcon and SIEM). Nothing has been built against a real cloud account yet: the first
real golden image is week 1 of the pilot (see the pilot plan).

**Decisions taken** (section 8): pilot on AWS eu-west-1, then Azure and on-prem vSphere (both
built); Splunk as the SIEM; GitHub for the code, with every pipeline also runnable as a `make`
target so no paid CI service is needed; Temporal as the workflow engine, with mutual TLS between
Forge and Temporal; Vault SSH CA for access; ufw as the single firewall on Ubuntu images; RHEL 8 and
RHEL 9 alongside Ubuntu 24.04 and Rocky 9; a curated set of CIS Level 2 controls on top of Level 1
(the additions register); Forge's own local accounts until SSO is connected. Decisions 6 to 15 in
section 8 were taken on 2 December 2026.

**Changed from this design while building** (the sections below are updated to match):

- The VM's Ansible run receives only server-controlled values (`/etc/forge/ansible-vars.json`),
  never the requester's free text, because Ansible templates its inputs (5.4).
- SSH certificates carry one principal, `<user>@<request-id>`, so each certificate opens exactly
  one VM (5.3, 6).
- Callback tokens are HMAC-signed rather than stored, and a callback is idempotent by body digest:
  the same callback can be retried, a different one is refused (6).
- Lease extensions are capped at the originally approved lease length; VMs approved through
  security review can only be extended by SecOps (5.7).
- OIDC sessions last 1 hour and are revoked on logout; only configured email domains can sign in.
  Local-account sessions are stored server-side and last 8 hours with a 30-minute idle timeout (6).
- Forge checks every certificate Vault signs and refuses one with extra principals or extensions,
  or valid longer than requested (6).
- The portal has no htmx: plain server-rendered pages plus one small script (5.8). It also has a
  Baseline page that explains every hardening control per distro and role.

**Verified so far:** the Go test suite (including attack and race tests), a security review of the
whole codebase with every finding fixed, Packer validation of all twelve image sources (four
distros × three targets), Postgres migrations against a real database, the Ubuntu 24.04 and Rocky 9
image steps run in containers (which found and fixed build bugs), Molecule tests of all seven
catalog modules on Ubuntu 24.04, Rocky 9, RHEL 8 and RHEL 9 (install, then a second run that changes nothing), and
a tool scan in December 2026 (govulncheck, go vet, staticcheck, gosec, gitleaks, trivy) whose one
real finding, Vault certificate lifetime, is fixed. **Not yet verified:** a real VM build, Falcon and Splunk against
live systems, an external penetration test.

---

## 1. Verdict

**Viable and worth building.** The two-layer model (thin CIS-hardened golden images + provision-time
role overlays) is the standard, proven pattern, and every external dependency it names
(Packer, Ansible, OpenTofu, OpenSCAP, Falcon API, osquery, Ollama) exists and has a usable interface.
Nothing in it needs new research.

What needs fixing before build is not the idea but **a set of gaps between the proposal, the mock and
reality** (section 3). The biggest ones:

1. The "readiness gate" needs to *prove* telemetry with an end-to-end nonce, not trust a heartbeat or the VM's own report.
2. Image IDs are modelled as one AMI per distro; you need a **distro × target × version image registry**.
3. Three hosting targets in one go triples Phase 1. **Pilot on one target.**
4. Ansible "push" into a private VPC needs network reach the portal shouldn't have — use **pull-mode (`ansible-pull` from a signed, pinned bundle)** via cloud-init.
5. "Tamper protection" can't *prevent* a sudo-capable developer stopping agents — it can only **detect** it. Design for detection.

**Where Go fits:** Go is the right language for the **control plane** — portal/API, policy, workflow
orchestration, verification gates, lease reaper, CLI and the Ollama scaffolder. Go should **not**
replace Packer HCL, Ansible roles or OpenTofu modules; those stay as the declarative "data plane"
and Go drives them. Rewriting them in Go would be the one infeasible part of this.

---

## 2. Feasibility by component

| Component | Feasible? | Notes |
|---|---|---|
| Packer + Ansible golden images, monthly | ✅ Yes | Standard. One Packer template per distro, `source` blocks per target (amazon-ebs, azure-arm, vsphere-iso). |
| CIS L1 via Ansible + OpenSCAP gate | ✅ Yes, with caveat | ComplianceAsCode/SSG ships CIS-aligned profiles for Ubuntu 22.04/24.04 and RHEL 9 family. These are **CIS-aligned, not CIS-certified** — scores won't match CIS-CAT exactly. Use per-role **tailoring files** so documented exceptions are tailored out instead of showing as failures. |
| Falcon in golden-image mode (no AID) | ✅ Yes | Install sensor, set CID, ensure no AID is captured before image seal (CrowdStrike's documented Linux imaging steps). First boot registers a fresh AID. |
| Falcon grouping tags `role/owner/env/request-id` | ⚠️ Needs change | Sensor grouping tags accept a restricted charset (letters, digits, `-`, `_`, `/`). Mock uses `role:developer` and an email owner — both need sanitising, e.g. `forge/role/developer`, `forge/owner/a-van-der-merwe`. Verify against your sensor version. |
| Falcon readiness check via API | ✅ Yes | Hosts API: filter by hostname + tag, confirm one device, recent `last_seen`, tags present. Official Go SDK: `github.com/crowdstrike/gofalcon`. |
| SIEM heartbeat verification | ✅ Yes, design-dependent | Must know the SIEM product (Splunk / Sentinel / Elastic / Wazuh). Ingestion latency can be **minutes** (not the ~400 ms shown in the mock); the gate needs a 10–15 min timeout and retries. |
| Multi-target (AWS, Azure, vSphere) | ⚠️ Feasible, expensive | Each target = separate image pipeline, OpenTofu module, network model, and image ID. Pilot one. |
| Ansible role overlays at provision time | ✅ Yes | Prefer pull mode (section 5.4). |
| osquery inventory & drift | ✅ Yes | `deb_packages`, `rpm_packages`, `python_packages`, `npm_packages`, `processes`, `listening_ports` exist. File hashing (`hash` table) needs explicit paths — scope it to `/usr/local/bin`, `/opt`, home `bin` dirs or it gets expensive. |
| Bastion SSH certificate handover | ✅ Yes | Needs an SSH CA (Vault SSH secrets engine, Teleport, or step-ca). The mock never collects the user's public key — add that, or issue via OIDC-bound short-lived certs. |
| Lease / retention tracking | ✅ Yes | Not designed in the proposal beyond a field. Needs a reaper: reminders → extension → shutdown → destroy → Falcon host hide. |
| Local Ollama module scaffolding | ✅ Yes, lowest value | `qwen2.5-coder:14b` runs fine on a single 16–24 GB GPU. But a deterministic Go template generator covers most new catalog roles; keep Ollama as Phase 5 and optional. |

---

## 3. Gaps & inconsistencies found

### Proposal vs mock

| # | Issue | Fix |
|---|---|---|
| G1 | **Developer role carries CIS exceptions but is auto-approved**, while proposal §6.3 says "elevated CIS exceptions" need approval. | Distinguish *standing* exceptions (pre-approved in the Exceptions Register, tied to a role version) from *ad-hoc* ones. Standing → auto-approve; ad-hoc → security approval. Encode in policy (OPA). |
| G2 | `goldenImageId: ami-…` is the same for AWS, Azure and vSphere. | Image registry keyed by `(distro, target, region) → {ref, version, built_at, oscap_score, sbom}`. Packer post-processor writes to it. |
| G3 | Request ID (`req-1043`), owner email and hostname sanitising are all **client-side**. | Server generates IDs; owner comes from the OIDC token; server validates hostname (RFC 1123, uniqueness, prefix rules per role). |
| G4 | Proposal mentions **ticket metadata**; mock has no ticket/cost-centre field. | Add `ticketRef` and `costCenter` (required for server role). |
| G5 | Handover issues an SSH cert, but **no public key** is collected. | Add a key field, or use OIDC-bound cert issuance via CLI (`forgectl ssh dev-ml-sandbox-01`). |
| G6 | Compute profiles (`4vcpu-16gb`) aren't mapped to real sizes. | Catalog maps profile × target → instance type / VM size / vSphere CPU+RAM. |
| G7 | No **quota** shown, though proposal §6.3 relies on quotas. | Show remaining quota per user/team on the form; enforce in policy. |
| G8 | Catalog modules aren't filtered by role or distro (e.g. Docker on Server role, VS Code Server on Server). | Each module declares `allowedRoles` and `supportedDistros`; form and policy both enforce. |
| G9 | Mock loads **Tailwind from a CDN** and Google Fonts. | Not acceptable for a security portal (CSP / supply chain). Build CSS at compile time and embed with `go:embed`. |
| G10 | Pipeline has no **failure / rollback** path. | Every stage needs a failure state; failed gate ⇒ VM quarantined (security group / NSG locked) and destroyed after N hours unless an operator intervenes. |
| G11 | No **decommission** flow. | Lease expiry ⇒ notify → stop → destroy → hide host in Falcon → close record. |

### Proposal vs reality

| # | Issue | Fix |
|---|---|---|
| R1 | "Heartbeat log arrives at SIEM" can be satisfied by *any* log. | **Nonce proof:** the workflow generates a random nonce, the VM logs `forge-verify request_id=… nonce=…` via `logger`/journald, the gate searches the SIEM for that exact string. Proves the full path: host → forwarder → TLS → SIEM index. |
| R2 | VM self-reports readiness (cloud-init health check). | Treat VM callback only as a *trigger*. Gates must verify independently via Falcon and SIEM APIs. |
| R3 | Root-owned configs + auditd watches don't stop a developer with sudo. | Accept it. Make loss **visible**: SIEM rule on heartbeat gap > 30 min, Falcon "sensor offline" alert, auditd watches forwarded *before* tampering. Use Falcon uninstall protection / maintenance token where your sensor version supports it on Linux. |
| R4 | `/tmp` exec exception "monitored via auditd" generates heavy noise. | Scope the audit rule to `execve` with `dir=/tmp` only, and rate-limit in the forwarder. |
| R5 | Monthly image rebuild doesn't patch existing long-lived VMs. | Already partly addressed in §4; make unattended security updates **part of the base image**, and report patch age into the fleet view. |

---

## 4. Target architecture (Go control plane)

```mermaid
flowchart LR
  U[User / OIDC] --> API[forge-api<br/>Go: portal + REST]
  CLI[forgectl<br/>Go CLI] --> API
  API --> PG[(Postgres)]
  API --> OPA[Embedded OPA<br/>policy: approval, quota]
  API --> GIT[(Git repo<br/>requests/ + catalog/)]
  API --> TMP[Temporal]
  TMP --> W[forge-worker<br/>Go activities]
  W --> TOFU[OpenTofu modules<br/>AWS / Azure / vSphere]
  TOFU --> VM[(Hardened VM)]
  VM -- cloud-init: ansible-pull<br/>signed bundle --> BUNDLE[(Ansible bundle store)]
  VM -- callback w/ one-time token --> API
  W --> FALCON[CrowdStrike API<br/>gofalcon]
  W --> SIEM[SIEM search API]
  W --> CA[SSH CA<br/>Vault]
  VM -- osquery + logs --> SIEM
  PACKER[Packer + Ansible + OpenSCAP<br/>monthly CI] --> REG[(Image registry<br/>in Postgres)]
  REG --> API
  SCAF[forge-scaffold<br/>Go + Ollama] --> GIT
```

### 4.1 Binaries

| Binary | Purpose | Key libraries |
|---|---|---|
| `forge-api` | Portal (server-rendered), REST API, OIDC or local accounts, VM callback and compliance-report endpoints | `net/http` (Go 1.22+ routing), `html/template`, `coreos/go-oidc`, `jackc/pgx`, embedded OPA |
| `forge-worker` | Temporal worker: runs provisioning, gates, lease and fleet-health workflows | `go.temporal.io/sdk`; `tofu` run as a subprocess; Falcon, Splunk/Elastic, Vault, Azure and vCenter called over plain REST (`internal/integrations`) |
| `forgectl` | CLI — submit a manifest, watch progress, get SSH cert. **This is Phase 2's exit criterion** ("CLI/API deployment from JSON manifest") | standard library `flag` |
| `forge-agent` | On the VM: signed bundle pull, AIDE baseline, SIEM metadata, callback, weekly compliance scan | standard library, static binary |
| `forge-bundle` | Build, sign (Ed25519) and verify the provisioning bundle | standard library |
| `forge-scaffold` | Phase 5: Ollama fills a JSON plan, policy checks it, Go renders the role → draft PR | Ollama REST API, `text/template` |
| `forge-imagereg` | Image factory: build list, OpenSCAP tailoring, scan gate, CVE gate (Trivy SBOM + report), image registration, import | small CLI run by `make image` |

The plan named `cobra`, `gofalcon`, `terraform-exec`, `vault/api`, `sqlc` and htmx; the build uses
the standard library and small REST clients instead, which keeps the dependency list (and
`govulncheck` surface) short.

Why **Temporal**: provisioning takes 10–30 min, approvals can wait days, gates poll with timeouts,
leases run for months. Temporal gives durable, resumable, retry-aware workflows with a first-class Go
SDK and a UI that replaces the mock's simulated stepper with real state. If running Temporal is a
non-starter for ops, `riverqueue/river` (Postgres-backed jobs in Go) is the lighter fallback, at the
cost of hand-rolling state machines.

### 4.2 Repository layout

The repository's `README.md` has the full, current table. In short:

```
forge/
├── cmd/          forge-api, forge-worker, forgectl, forge-agent, forge-bundle,
│                 forge-scaffold, forge-imagereg
├── internal/
│   ├── manifest/, catalog/, baseline/   request types; catalog and registers; baseline explanations
│   ├── policy/                          embedded OPA (rego/decision.rego)
│   ├── workflow/, activities/           Temporal workflows (pure orchestration) and side effects
│   ├── provision/, gitops/, bootstrap/  tofu runner, request commits, cloud-init user-data
│   ├── gates/{falcon,siem,oscap,cve}    independent verification gates
│   ├── integrations/                    Falcon, Splunk/Elastic, Vault SSH, Azure, vCenter, webhook
│   ├── api/                             service layer, JSON API, portal (web/), OIDC and local accounts
│   ├── store/                           memory and Postgres stores, embedded migrations
│   ├── imagereg/, tailor/               image registry, OpenSCAP tailoring
│   └── bundle/, scaffold/, config/, …   bundle signing, catalog scaffolder, configuration
├── catalog/      catalog.yaml (registers included), images.yaml, baseline.yaml
├── infra/        packer/, ansible/ (image roles + provision bundle), tofu/, oscap/ (generated)
├── deploy/       control-plane kit, systemd timer, Splunk guide
└── scripts/, Makefile   every pipeline as a make target
```

---

## 5. Key designs

### 5.1 Manifest (the contract)

Keep the mock's `forge.secops.internal/v1alpha1 / HardenedVMRequest` shape, with corrections (server-owned
fields, ticket, SSH key, image resolved server-side):

```go
package manifest

type HardenedVMRequest struct {
	APIVersion string   `json:"apiVersion" yaml:"apiVersion"` // forge.secops.internal/v1alpha1
	Kind       string   `json:"kind"       yaml:"kind"`       // HardenedVMRequest
	Metadata   Metadata `json:"metadata"   yaml:"metadata"`
	Spec       Spec     `json:"spec"       yaml:"spec"`
}

type Metadata struct {
	RequestID    string `json:"requestId"`    // server-generated, e.g. req-20261125-0007
	Hostname     string `json:"hostname"`     // RFC 1123 label, validated + uniqueness-checked
	Owner        string `json:"owner"`        // from OIDC token, never from the form
	Team         string `json:"team"`
	TicketRef    string `json:"ticketRef,omitempty"`
	CostCenter   string `json:"costCenter,omitempty"`
	ApprovalTier string `json:"approvalTier"` // set by policy, not by the client
}

type Spec struct {
	Distro         string          `json:"distro"`         // ubuntu-24.04 | rocky-9 | ...
	Target         string          `json:"target"`         // aws-eu-west-1 | azure-za-north | onprem-vsphere
	ComputeProfile string          `json:"computeProfile"` // standard | engineering | heavy
	LeaseDays      int             `json:"leaseDays"`      // 90 | 180 | 365
	Role           string          `json:"role"`           // server | developer | workstation
	Modules        []ModuleRef     `json:"modules"`
	SSHPublicKey   string          `json:"sshPublicKey,omitempty"`
	AdHocExceptions []ExceptionRef `json:"adHocExceptions,omitempty"` // forces security approval
	// Telemetry is NOT a user field: it is always on and injected server-side.
}

type ModuleRef struct {
	ID      string `json:"id"`      // docker-ce
	Version string `json:"version"` // must match catalog pin
}
```

The **resolved** manifest (what gets committed to Git and executed) adds `image` (from the registry),
`instanceType`, `overlayVersion`, `bundleCommit`, and `falconTags`. Committing the *resolved* version
makes every VM reproducible from its request file.

### 5.2 Policy (approval, quota) — embedded OPA

```rego
package forge.decision

default tier := "security-review"

tier := "auto-approved" if {
	input.request.spec.role in {"developer", "workstation"}
	count(input.request.spec.adHocExceptions) == 0
	input.quota.remaining_vms > 0
	input.quota.remaining_vcpu >= input.profile.vcpu
}

tier := "team-lead-review" if {
	input.request.spec.role == "server"
	input.request.spec.target != "prod"
}

deny contains msg if {
	some m in input.request.spec.modules
	not input.request.spec.role in data.catalog.modules[m.id].allowedRoles
	msg := sprintf("module %s not allowed for role %s", [m.id, input.request.spec.role])
}
```

```go
// internal/policy/policy.go
q, err := rego.New(
	rego.Query("data.forge.decision"),
	rego.Load([]string{"policy/rego"}, nil),
	rego.Store(catalogStore), // catalog.yaml loaded as data
).PrepareForEval(ctx)
```

Policy is version-controlled with the catalog, so changing "who needs approval" is a reviewed PR,
not a code change.

### 5.3 Provisioning workflow (Temporal)

```go
// internal/workflow/provision.go
func ProvisionVM(ctx workflow.Context, req manifest.Resolved) (Result, error) {
	ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	})
	var a *activities.Activities
	setStage := func(s Stage) { _ = workflow.ExecuteActivity(ctx, a.RecordStage, req.RequestID, s).Get(ctx, nil) }

	// 1. Approval (may wait days)
	setStage(StageApproval)
	if req.Metadata.ApprovalTier != "auto-approved" {
		var decision Approval
		sig := workflow.GetSignalChannel(ctx, "approval")
		timer := workflow.NewTimer(ctx, 7*24*time.Hour)
		sel := workflow.NewSelector(ctx)
		sel.AddReceive(sig, func(c workflow.ReceiveChannel, _ bool) { c.Receive(ctx, &decision) })
		sel.AddFuture(timer, func(workflow.Future) { decision = Approval{Approved: false, Reason: "expired"} })
		sel.Select(ctx)
		if !decision.Approved {
			return Result{Status: "rejected"}, nil
		}
	}

	// 2. Commit resolved manifest to Git (audit trail)
	setStage(StageCommit)
	if err := workflow.ExecuteActivity(ctx, a.CommitManifest, req).Get(ctx, nil); err != nil {
		return Result{}, err
	}

	// 3. OpenTofu apply — user-data carries nonce, one-time callback token, bundle ref
	setStage(StageInfra)
	var vm VMInfo
	if err := workflow.ExecuteActivity(ctx, a.TofuApply, req).Get(ctx, &vm); err != nil {
		return Result{}, err
	}

	// 4. Wait for host callback (cloud-init + ansible-pull + oscap finished)
	setStage(StageOverlay)
	var cb HostCallback
	if !waitSignal(ctx, "host-callback", 45*time.Minute, &cb) || !cb.AnsibleOK {
		return quarantine(ctx, a, req, vm, "overlay failed or timed out")
	}

	// 5–7. Independent verification gates (do not trust the callback)
	gctx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 20 * time.Minute,
		HeartbeatTimeout:    time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{InitialInterval: 30 * time.Second, MaximumAttempts: 20},
	})
	setStage(StageFalcon)
	var aid string
	if err := workflow.ExecuteActivity(gctx, a.VerifyFalcon, req, vm).Get(ctx, &aid); err != nil {
		return quarantine(ctx, a, req, vm, "falcon gate: "+err.Error())
	}
	setStage(StageSIEM)
	if err := workflow.ExecuteActivity(gctx, a.VerifySIEMNonce, req).Get(ctx, nil); err != nil {
		return quarantine(ctx, a, req, vm, "siem gate: "+err.Error())
	}
	setStage(StageCompliance)
	var score oscap.Score
	if err := workflow.ExecuteActivity(gctx, a.EvaluateOSCAP, req, cb.ARFObjectKey).Get(ctx, &score); err != nil || !score.Pass {
		return quarantine(ctx, a, req, vm, "compliance gate failed")
	}

	// 8. Handover: open network access, issue SSH cert, notify
	setStage(StageHandover)
	if err := workflow.ExecuteActivity(ctx, a.Handover, req, vm, aid).Get(ctx, nil); err != nil {
		return Result{}, err
	}

	// 9. Hand off to a long-running lease workflow (child, abandoned on parent close)
	cwo := workflow.ChildWorkflowOptions{
		WorkflowID:        "lease-" + req.Metadata.RequestID,
		ParentClosePolicy: enums.PARENT_CLOSE_POLICY_ABANDON,
	}
	workflow.ExecuteChildWorkflow(workflow.WithChildOptions(ctx, cwo), LeaseWorkflow, req, vm)
	return Result{Status: "ready", AID: aid, CISScore: score.Percent}, nil
}
```

**Quarantine** = lock the VM's security group/NSG to deny all ingress except the SecOps jump host,
alert SecOps, and destroy after 24 h unless an operator signals `release` or `retry`.

### 5.4 Host bootstrap (pull model, no inbound SSH from the portal)

`internal/bootstrap` renders cloud-init user-data with `text/template`:

```yaml
#cloud-config   (simplified; the real template is internal/bootstrap/userdata.tmpl)
hostname: {{ .Hostname }}
write_files:
  - path: /etc/forge/request.json        # full resolved manifest, read by forge-agent only
  - path: /etc/forge/ansible-vars.json   # server-controlled fields only, for Ansible
  - path: /etc/forge/callback-token      # one-time token, 0600, deleted after use
runcmd:
  # Falcon: tags + restart (sensor enabled in the image, sealed without an AID)
  - /opt/CrowdStrike/falconctl -s -f --tags=forge/role/developer,...
  # SIEM: host metadata for the forwarder, then restart it
  - /usr/local/sbin/forge-agent siem-meta --request /etc/forge/request.json --restart-unit rsyslog
  # Role overlay + catalog modules from a signed, pinned bundle
  - /usr/local/sbin/forge-agent pull --url {{ .BundleURL }} --commit {{ .BundleCommit }} --dest /var/lib/forge/bundle
  - ansible-playbook -i localhost, -c local /var/lib/forge/bundle/site.yml -e @/etc/forge/ansible-vars.json
  # Baseline: packages + hashes, then OpenSCAP with the tailoring file baked into the image
  - /usr/local/sbin/forge-agent baseline --out /var/lib/forge/baseline.json
  - oscap xccdf eval --profile {{ .OSCAPProfile }} --tailoring-file {{ .OSCAPTailoring }} --results-arf /var/lib/forge/arf.xml {{ .SSGDatastream }} || true
  # Nonce proof for SIEM gate
  - logger -t forge-verify "request_id={{ .RequestID }} nonce={{ .Nonce }}"
  # Callback (one-time token, 2 h expiry)
  - /usr/local/sbin/forge-agent callback --url {{ .CallbackURL }} --token-file /etc/forge/callback-token --arf /var/lib/forge/arf.xml --baseline /var/lib/forge/baseline.json --ansible-rc /var/lib/forge/ansible.rc
```

Ansible gets a separate, reduced vars file because Ansible before 2.19 templates every string it
reads: a ticket reference like `{{ lookup('pipe', ...) }}` in the full manifest would run as root
on the VM. Requester free text (ticket, cost center, SSH key comment) also has strict formats.

`forge-agent` is a **small static Go binary baked into the golden image** (alongside Falcon, the
forwarder, auditd rules, osquery). It handles bundle download + signature verification (cosign/minisign
or Ed25519 via `crypto/ed25519`), baseline export, and the authenticated callback. It is the only
custom code on the host.

Why pull over push: the portal never needs SSH reach into private VPCs/VNets/on-prem VLANs, there's
no long-lived SSH key for an automation user, and "zero manual SSH" (Phase 3 exit) is satisfied by design.

### 5.5 Verification gates

```go
// internal/gates/siem/siem.go
type Searcher interface {
	// FindNonce returns nil once an event with the nonce for this request is indexed.
	FindNonce(ctx context.Context, hostname, requestID, nonce string) (Hit, error)
}
// implementations: splunk (REST search jobs), sentinel (Log Analytics query API), elastic (_search)
```

```go
// internal/gates/falcon/falcon.go — sketch
func (g *Gate) Verify(ctx context.Context, hostname string, wantTags []string) (aid string, err error) {
	filter := fmt.Sprintf("hostname:'%s'+last_seen:>'now-15m'", hostname)
	ids, err := g.queryDeviceIDs(ctx, filter) // hosts.QueryDevicesByFilter via gofalcon
	if err != nil { return "", err }
	switch {
	case len(ids) == 0:
		return "", retryable("sensor not registered yet")
	case len(ids) > 1:
		return "", fatal("duplicate AIDs for hostname — possible image AID leak") // catches a bad golden image
	}
	dev, err := g.deviceDetails(ctx, ids[0])
	if err != nil { return "", err }
	if missing := diff(wantTags, dev.Tags); len(missing) > 0 {
		return "", retryable("tags not applied yet: " + strings.Join(missing, ","))
	}
	return ids[0], nil
}
```

The **duplicate-AID check** is a cheap way to detect a golden image that was sealed with an AID still in it.

The OpenSCAP gate parses the ARF, applies the role's tailoring, and fails on any failed rule *not*
listed in the Exceptions Register for that role version. The score is recorded in the fleet view.

### 5.6 Image factory integration

Packer runs from `make image` (scripts, no CI service required): a systemd timer on a build VM fires
monthly, and an operator starts it by hand for critical CVEs. Any CI system can call the same target.
After build, the script runs `forge-imagereg register --distro rocky-9 --target aws-eu-west-1 --manifest packer-manifest.json --arf …`,
which re-scores the ARF and refuses an image that fails the gate. CIS choices the profile leaves
open (such as the firewall, ufw on Ubuntu) are set per distro in the catalog (`oscapValues`) and
written into the tailoring file, so remediation and the scan use the same choice.
Images are **only selectable once registered with a passing score**; the previous version stays
selectable for 30 days, then is deprecated. The portal always resolves `distro + target` to the newest
passing image at request time and pins it into the resolved manifest.

### 5.7 Lease & fleet

`LeaseWorkflow` (Temporal, months-long, cheap): reminders at T-14d / T-3d → owner can extend via
portal → at expiry: stop → 7-day grace → `tofu destroy` → hide host in Falcon → close record.
An extension never sets the expiry further ahead than the originally approved lease length, so an
owner can keep renewing a VM they use but cannot stack extensions into a lease nobody approved.
VMs approved through security review (ad-hoc CIS exceptions) can only be extended by SecOps. An
hourly `FleetHealth` Temporal cron pulls Falcon `last_seen` and SIEM last-event time per host to
populate the fleet table with *real* posture (replacing the mock's static values) and notifies
SecOps when either goes stale.

Each VM also reruns the tailored OpenSCAP scan weekly (`forge-compliance-scan` timer) and reports
the result to the portal, authenticated by a secret the VM generated at handover, and to the SIEM.
The fleet and detail pages show the latest result, so drift from the baseline is visible.

### 5.8 Portal

- Server-rendered `html/template` with one small script (`forge.js`), embedded via `go:embed`. Keeps
  the whole stack Go, no SPA build chain, and a strict CSP with no inline script or style.
- Keep the mock's best idea: **live manifest preview** — the form posts to `/requests/preview`, which
  returns the resolved YAML from the server (so the preview shows what will really run, including
  the real image ID and policy decision).
- **Baseline page** (`/baseline`): each hardening control in plain words per distro and role, what it
  is, why it matters, how Forge applies it and a command to check it, with its status worked out
  from the additions and exceptions registers. Doubles as onboarding material.
- Pipeline tab: stages read from the workflow's recorded stage table; live updates via SSE.
- Ollama tab: restricted to `catalog-maintainer` role; it only ever opens a Git PR.

### 5.9 Ollama scaffolder (Phase 5)

`forge-scaffold` does: (1) ask Ollama to fill a small JSON *plan* (packages, downloads, links, a
verify command) with structured output — the model never writes Ansible; (2) check the plan against
policy (no plain http, no protected paths such as Falcon, audit, SSH, sudo or logging, no shells as
verify commands, plain package names only); (3) render the role from a fixed, builtin-only Go
template with every checksum left as `REPLACE` for a human to fill from the publisher; (4) optionally
open a *draft* PR with a reviewer checklist. `make catalog-check` then runs `yamllint`,
`ansible-lint --profile production` and Molecule on Ubuntu 24.04, Rocky 9, RHEL 8 and RHEL 9. Nothing reaches the
catalog without human review.

---

## 6. Security of the control plane itself

The portal can create VMs in production networks and issue SSH certs — it is a high-value target.

- Worker credentials: cloud roles scoped to tagged resources in designated subnets only; Falcon API
  client with `Hosts: read` + `Host Group` scopes only; SIEM search account read-only on one index.
- Secrets: the control-plane kit keeps them in a root-only `/etc/forge/secrets.env` generated by
  `gen-secrets.sh`; move them to Vault or a cloud secret manager when one is available.
- Callback tokens: HMAC-signed, bound to the request ID, 2 h expiry, minted inside an activity so
  they never enter workflow history. The first callback is recorded by the digest of its body: the
  same callback can be retried after an error on our side, any other is refused, so the evidence the
  gates read cannot be swapped.
- SSH certificates: 8 hours, owner only, one principal `<user>@<request-id>` that only that VM's
  principals file lists, so a certificate (or two users whose emails map to the same username)
  cannot reach another VM. Forge refuses any certificate Vault returns with extra principals or
  extensions, or valid longer than requested (plus 5 minutes of clock skew).
- Portal sessions: OIDC 1 hour, revoked on logout; local accounts 8 hours with a 30-minute idle
  timeout, stored server-side; sign-in limited to configured email domains, because identities are
  keyed on email. Local accounts need administrator approval, and approvers, SecOps and
  administrators need TOTP. Dev mode refuses cross-site requests and non-loopback hosts.
- Every state change is an append-only audit event (Postgres + forwarded to the SIEM).
- RBAC: `requester`, `approver` (per team), `secops`, `catalog-maintainer`, `admin`. Approver can't approve own request.
- Supply chain: Go modules pinned and scanned (`govulncheck` in `make check`); Ansible bundle signed; images registered only by the build identity.
- Forge and Temporal talk over mutual TLS (`TEMPORAL_TLS_*`), so nothing else on the network can signal workflows.

---

## 7. Revised phased rollout

Rough effort assumes 2–3 engineers; adjust to your team.

| Phase | Deliverables | Exit criteria | Est. |
|---|---|---|---|
| **0. Decisions** | Answer section 8. | Pilot target, SIEM, Git host, workflow engine agreed. | 1 wk |
| **1. Golden image (1 target, 2 distros)** | Packer for Ubuntu 24.04 + Rocky 9 on the pilot target; base CIS role; Falcon imaging; forwarder + auditd + osquery + `forge-agent` baked; OpenSCAP tailoring; `forge-imagereg`. | OpenSCAP pass; two VMs from the same image get **different AIDs**; nonce found in SIEM. | 4–6 wks |
| **2. Engine + CLI** | `forge-worker` (Temporal), OpenTofu module, cloud-init bootstrap, Falcon/SIEM/OSCAP gates, quarantine, Server + Developer overlays, top-10 catalog roles, `forgectl`. | `forgectl apply req.yaml` → verified, handed-over VM with no human steps; failed gate ⇒ quarantine. | 6–8 wks |
| **3. Portal + approvals + leases** | `forge-api` with OIDC, form, live preview, OPA approvals, fleet view, lease workflow, SSH CA. | Standard dev VM self-served end-to-end; server role routed to approver. | 4–6 wks |
| **4. Second target + Workstation role** | Add the next hosting target and the Workstation overlay. | Same exit as Phase 2 on target #2. | 3–5 wks |
| **5. Scaffolder** | `forge-scaffold` + Ollama + Molecule + custom lint rules. | New catalog role from request to merged PR with all gates green. | 2–3 wks |

Compared with the proposal: CLI moves ahead of the portal (it already was the Phase 2 exit), multi-target
is deferred, and Ollama drops to last.

---

## 8. Decisions needed before build

1. **Pilot target** — AWS, Azure or vSphere? *Decided: AWS eu-west-1 first; Azure and vSphere are built.*
2. **SIEM product** — determines the `siem.Searcher` implementation and realistic gate timeouts. *Decided: Splunk (Elastic also supported); receiver details pending.*
3. **Git host** — GitHub or GitLab (approval PRs, catalog, CI for Packer). *Decided: GitHub; pipelines run as `make` targets, no paid CI needed.*
4. **Workflow engine** — Temporal (recommended) vs River if running Temporal isn't acceptable. *Decided: Temporal.*
5. **SSH access model** — Vault SSH CA, Teleport, or existing bastion. *Decided: Vault SSH CA (`make vault-ssh-ca`).*
6. **Exceptions Register owner** — who signs off on standing exceptions per role version. *Decided (2 Dec 2026): the security architecture lead, with a deputy, reviewing the register quarterly; `approvedBy` names the role.*
7. **Developer sudo** — confirm developers keep sudo; if so, accept detect-not-prevent for agent tampering (R3). *Decided: developers keep sudo; tampering is detected (Falcon, audit tamper rules, AIDE, weekly scan), not prevented.*

Security decisions taken on 2 December 2026:

8. **Curated image additions** ADD-IMG-001 to 007 — *approved*. Watch for SCTP users (telecom-style
   workloads) and SHA-1-only peers in the pilot. Each entry lists only the distros where its rules
   are really Level 2: RHEL 8's benchmark already has ADD-IMG-001 to 004 at Level 1, and Ubuntu's
   has ADD-IMG-004. `forge-imagereg tailor -datastream` refuses an addition the distro's CIS
   Level 1 profile already selects, and `catalog/baseline.yaml` records per-distro CIS levels
   (`levels`) so the Baseline page shows such controls as CIS Level 1 there.
9. **RHEL-family crypto policy** — *`DEFAULT:NO-SHA1`* or stricter. `FUTURE` breaks too many
   internal services; plain `DEFAULT` still accepts SHA-1 signatures. The CIS Level 1 profile
   already sets `DEFAULT:NO-SHA1` plus modules against CBC SSH ciphers and weak MACs (and
   `NO-RPMSHA1` on EL9), so ADD-IMG-008, which required exactly `DEFAULT:NO-SHA1`, contradicted
   it and was removed on 2 December 2026 (found by the RHEL 8 container run).
10. **sudo re-authentication** — *15 minutes* (the CIS maximum). The CIS Level 1 profile already
    enforces this for password sudo, so nothing is added. It does not apply to the VM owner, who
    signs in with an SSH certificate, has no password and therefore has `NOPASSWD` sudo; their
    sudo use is audited instead (ADD-IMG-006) and forwarded to the SIEM.
11. **Partition layout** — *separate LVM volumes* for `/var`, `/var/tmp`, `/var/log`, `/var/log/audit`
    and `/home` (`/tmp` stays the size-capped tmpfs it already is), so logs cannot fill the root disk and CIS mount options apply per volume.
    Plan: [partition-layout-plan.md](partition-layout-plan.md) (a second LVM disk in each image).
12. **fapolicyd** — *off*. Pilot it later in audit mode on the server role only; on developer VMs it
    blocks compilers and toolchains.
13. **`siem_audit_keys`** — *empty (forward every audit event) during the pilot*; filter to `forge_`,
    `modules` and `privileged` only if SIEM volume or cost demands it.
14. **Portal accounts** — *Forge's own local accounts until SSO is connected*: self-registration
    with administrator approval, TOTP for approvers, SecOps and administrators, personal API tokens
    for `forgectl` and integrations. SSO will reuse the same user table and sessions.
15. **eth_hacker_workbench** — connects through the API with a dedicated account and API token,
    read-only at first.
