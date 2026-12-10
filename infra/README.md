# infra/ — Phase 1 image factory

Declarative "data plane". Packer, Ansible, OpenSCAP and OpenTofu stay in their
native formats; Go (`forge-imagereg`) glues them together and enforces gates.
Distros: **Ubuntu 24.04, Rocky Linux 9, RHEL 8, RHEL 9**, on AWS, Azure and vSphere (12 builds,
listed in `packer/builds.json`). The pilot starts on AWS. The portal's Baseline page explains each
hardening control these images apply.

## Build flow

| # | Step | Where | Fails the build when |
|---|---|---|---|
| 0 | wait for first-boot cloud-init | `packer/forge.pkr.hcl` | — |
| 1 | base packages, `/tmp` tmpfs, firewall (SSH kept open), SCAP content | `ansible/image-prepare.yml` | content download checksum mismatch |
| 2 | verify catalog rule/profile IDs against **this** datastream | `forge-imagereg tailor -datastream` | an exception names a rule that doesn't exist; `infra/oscap` is stale |
| 3 | generate CIS remediation from the tailored profile | `ansible/image-cis-generate.yml` | — |
| 4 | apply it | `ansible/image-cis-apply.yml` | remediation errors |
| 5 | auditd tamper rules, rsyslog→SIEM (TLS), AIDE, Falcon (no AID), osquery, forge-agent, auto security updates | `ansible/image-agents.yml` | any pin/secret is unset |
| 6 | OpenSCAP scan → ARF + HTML | `ansible/image-scan.yml` | oscap errors |
| 7 | **gate** | `forge-imagereg gate` | any rule fails, or fewer than `minEvaluatedRules` evaluated |
| 7b | **CVE gate**: copy only the package database and OS release files off the VM; on the build host Trivy writes a CycloneDX SBOM and scans it | `scripts/image-cve-scan.sh`, `forge-imagereg cvegate` | a Critical or High CVE with a fix already shipped and no current entry in `catalog/cve-exceptions.yaml`; an SBOM under 100 packages or a scan that found no OS |
| 8 | seal: delete Falcon AID, machine-id, host keys, osquery DB, forwarder queue, logs; unregister from Red Hat (RHEL); rebuild the AIDE database last | `ansible/image-seal.yml` | an AID is still set; machine-id not reset |
| 9 | register | `scripts/image-register.sh` → Postgres, or `catalog/images.yaml` to commit | register re-scores and refuses failing ARFs |

Hardening and scanning use the **same datastream and tailoring file**, so what
is remediated is exactly what is checked. Image-wide exceptions live in
`catalog/catalog.yaml` (`imageExceptions`, each with justification, approver
and review date). Choices the CIS profile leaves open are set per distro in
`oscapValues`: Ubuntu sets `var_network_filtering_service: ufw`, so remediation
configures ufw rather than adding nftables. Curated rules selected on top of
CIS Level 1 (Security's "CIS Level 1 + curated Level 2" baseline) live in
`imageAdditions`, with the threat each counters, any XCCDF values they need,
an approver and a review date; a rule can't be both added and excepted.
`make tailor` regenerates
`oscap/*.xml`, and `go test ./infra` fails if they're stale.

Evidence kept per build in `build/evidence/<source>-<version>/` on the build
host (archive it to your evidence store; keep 400 days): ARF, HTML report,
generated remediation playbook, gate JSON, SBOM (`sbom.cdx.json`), Trivy
report (`vulns.json`), CVE gate JSON, Packer manifest. The registry records
each image's SBOM SHA-256, so the SBOM in the evidence store can be matched to
the image it describes.

## Running the pipelines (no CI service needed)

Every pipeline is a script in `scripts/` behind a `make` target. They run the
same on a laptop, on a build VM, or under any CI system; the files in
`.github/workflows/` are optional, manual-only wrappers around these targets.

| Target | Script | Does |
|---|---|---|
| `make check` | `check.sh` | go test, Go dependency scan (govulncheck), tailoring drift, yamllint + ansible-lint, packer validate |
| `make builds [ONLY=…]` | — | lists `packer/builds.json` (validated against the catalog) |
| `make image [ONLY=aws\|azure\|vsphere\|<source>]` | `image-build.sh` | Packer build → gate → evidence → register, one source at a time |
| `make image-factory` | — | `check` then `image`: what the build VM's timer runs |
| `make image-register IMAGE_VERSION=…` | `image-register.sh` | re-register an earlier build from its evidence |
| `make bundle` | `bundle-publish.sh` | test, lint, sign, verify and (if `BUNDLE_BUCKET`) upload the provisioning bundle |
| `make catalog-check [BASE=origin/main]` | `catalog-check.sh` | catalog tests + lint, Molecule for changed modules (if installed; `ALL_MODULES=1` for all; docker-ce and vscode-server use the privileged `catalog-systemd` scenario) |

`DRY_RUN=1` prints the packer / register / upload commands instead of running
them. `SKIP_LINT=1`, `SKIP_PACKER=1` and `SKIP_VULN=1` skip those checks on
boxes without Python, Packer or network access.

**Configuration** is environment variables, listed in
`scripts/image-factory.env.example`. Cloud logins come from the machine, not
the file: an AWS instance profile, `az login --identity` for Azure, a vSphere
build account.

**Scheduled builds on a build VM** (one per network that can reach its
targets; set `ONLY=vsphere` on the datacenter one):

```sh
sudo useradd --system --create-home --home-dir /var/lib/forge-build forge-build
sudo git clone <repo> /opt/forge && sudo chown -R forge-build: /opt/forge
sudo install -d -m 0750 /etc/forge
sudo install -m 0640 -o root -g forge-build scripts/image-factory.env.example /etc/forge/image-factory.env  # fill in
sudo cp deploy/systemd/forge-image-factory.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now forge-image-factory.timer
sudo systemctl start forge-image-factory     # build now (e.g. for a critical CVE)
journalctl -u forge-image-factory -f
```

The timer fires at 02:00 UTC on the 3rd of each month; the unit fast-forwards
`/opt/forge` to `main` first. With `FORGE_DATABASE_URL` set, images register
straight into Postgres. Without it they are appended to `catalog/images.yaml`;
set `OPEN_PR=1` (needs `gh`) to push a branch and open a pull request, or
commit the file by hand.

The build list lives in `packer/builds.json` (source → distro, catalog target,
builder, provider). `go test ./infra` checks it against the catalog and the
Packer template.

## Before the first build

1. Fill the remaining `REPLACE`s in `ansible/group_vars/all.yml`: Falcon
   sensor URLs + SHA-256 (from your Falcon console), the SIEM receiver
   (`WRITE=1 make siem-check`, see `deploy/splunk/README.md`), and the Vault
   SSH CA public key (`WRITE=1 make vault-ssh-ca`). ComplianceAsCode 0.1.82 and osquery 5.24.1
   are pinned already; mirror them internally and repoint the URLs.
2. Copy `packer/pilot.pkrvars.hcl.example` to `pilot.pkrvars.hcl`.
3. Provide `FALCON_CID` and `SIEM_CA_PEM` (or `SIEM_CA_PEM_FILE`) in the
   environment: see `scripts/image-factory.env.example`.
4. A build host in the build VPC (Packer, Ansible core 2.17, Go, and Trivy
   from `sudo scripts/install-trivy.sh /usr/local/bin`, pinned and
   checksum-checked) whose instance profile has the Packer amazon-ebs
   permissions. Trivy downloads its vulnerability database on each run;
   point `TRIVY_DB_REPOSITORY` at an internal mirror if the host has no
   internet access.

## Things to verify on the first run (marked VERIFY in files)

- **Rocky SCAP content.** The catalog points at Rocky's
  `ssg-rl9-ds.xml`. If that file doesn't exist, or if most rules come back
  `notapplicable` (RHEL content on Rocky), step 7 fails with "datastream may
  not match this OS". Options then: Rocky's own package, an upstream
  ComplianceAsCode build, or AlmaLinux 9 (upstream ships `almalinux9`).
- **Rule IDs** for the three developer exceptions and two image exceptions.
  Step 2 checks them against the real datastream and names any that are wrong.
- Rocky AMI owner ID and root device name in `packer/forge.pkr.hcl`.
- **RHEL**: the Red Hat AMI name filters and Azure SKUs (`8-lvm-gen2`,
  `9-lvm-gen2`) in `packer/forge.pkr.hcl`; both are pay-as-you-go and use
  RHUI. vSphere RHEL builds register with an activation key (`rhsm_org`,
  `rhsm_activation_key`, sensitive Packer variables) and unregister at seal.
  RHEL 8's dnf, firewalld and SELinux Python bindings exist only for
  platform-python 3.6, which ansible-core 2.17+ cannot target, so RHEL 8
  builds run with ansible-core 2.16: `scripts/image-build.sh` keeps it in
  `build/ansible-2.16` and passes it to Packer (`ansible_playbook_el8`).
  RHEL 8's sshd_config does not read `/etc/ssh/sshd_config.d`, so
  `forge_ssh_ca` adds the `Include` at its top. All three were found by a
  container run of the RHEL 8 image steps on 2 December 2026 (as was the
  rsyslog snippet check, which needs a work directory on every distro).
  The curated additions are checked against each RHEL datastream at step 2
  of the first build.
- `falconctl -g --aid` wording on your sensor version (seal asserts no
  32-hex AID appears in its output).
- First-pass CIS failures. Expect some. Each one is either fixed in a role or
  added to `imageExceptions` with a justification — the gate stays strict.

## Layout

| Path | What |
|---|---|
| `packer/forge.pkr.hcl` | `amazon-ebs`, `azure-arm` and `vsphere-clone` sources (× 4 distros, see `builds.json`), ordered steps, encrypted AMI, IMDSv2, 90-day deprecation |
| `ansible/roles/forge_base` | Full upgrade, openscap-scanner, ansible-core (for provision-time pull), `/tmp` tmpfs |
| `ansible/roles/forge_firewall` | ufw (Ubuntu, unused nftables package removed) / firewalld (RHEL family) default-deny, SSH from allowed CIDRs only |
| `ansible/roles/forge_ssg` | Pinned SCAP content, tailoring files, remediation generation |
| `ansible/roles/forge_auditd` | Tamper-detection audit rules; audit → syslog (local6) |
| `ansible/roles/forge_siem_forwarder` | rsyslog → SIEM, TLS x509/name, disk-assisted queue, JSON with Forge metadata; optional audit-key filter (`siem_audit_keys`) |
| `ansible/roles/forge_aide` | AIDE reports to syslog local5 (→ SIEM); image database rebuilt last at seal, its SHA-256 kept in the image and build evidence; first boot checks once against it, then adopts the host's own baseline |
| `ansible/roles/forge_falcon` | Pinned sensor, CID, enabled-but-stopped (golden-image mode) |
| `ansible/roles/forge_osquery` | Pinned osquery; packages, runtimes, binaries + hashes, ports, users |
| `ansible/roles/forge_agent` | `forge-agent` binary, bundle public key, image metadata, weekly compliance scan timer |
| `ansible/roles/forge_updates` | unattended-upgrades / dnf-automatic, security only, no auto-reboot |
| `ansible/roles/forge_scan`, `forge_seal` | Scan + fetch; identity removal with assertions |
| `oscap/` | Generated tailoring files (do not edit; `make tailor`) |
| `tofu/modules/aws-vm`, `azure-vm`, `vsphere-vm` | Provision-time VM modules (Phases 2 and 4) |
| `infra_test.go` | Consistency checks between these files and the Go code |

Runtime operations (`Isolate`/`Release`/`Stop`/`Start`) are in
`internal/provision/tofu.go`: quarantine swaps the security group, NSG or port
group through OpenTofu; power state goes through the Azure and vCenter APIs
(`internal/integrations/azurevm`, `vspherevm`).

## Weekly compliance scans

Every image carries `forge-compliance-scan.timer` (Sundays 02:00 plus up to
3 h random delay, `Persistent=true` to catch up after downtime; change with
`forge_compliance_scan_calendar` / `forge_compliance_scan_delay`). It runs
`forge-agent scan` only once `/etc/forge/request.json` exists, so image builds
and unprovisioned boots skip it. The scan re-runs OpenSCAP with the VM's own
provisioning profile, tailoring and datastream at idle priority, and scores it
against the role's allowed failures (image exceptions are already deselected
in the tailoring; standing and approved ad-hoc exceptions come from the
request). Results stay in `/var/lib/forge/compliance` (`arf.xml`, `last.json`,
root only), and syslog `local5` (tag `forge-compliance`) carries them to the
SIEM:

| Line | Severity | Meaning |
|---|---|---|
| `result=pass percent=… passed=… failed=0 excepted=…` | notice | Every failure is covered by an exception |
| `result=drift … new_failures=N fixed=M reason="…"` | warning | Rules fail outside the register, or too few rules were evaluated (content no longer matches the OS) |
| `result=drift rule=<id> state=new\|still_failing` | warning | One per failing rule (at most 50), compared with last week |
| `result=error reason="…"` | err | The scan could not run |

Alert on `forge-compliance` lines with `result=drift` or `result=error`.

The scan also reports to forge-api (`POST /api/v1/compliance/<request-id>`)
with a secret the VM generated at provisioning (`/etc/forge/report.json`,
root only; forge-api only stored its hash, sent with the callback). The portal's
Fleet page shows the latest result per VM (pass, or drift with the number of
failing rules and since when; *stale* after 9 days without a report), the
request page lists the failing rules, and result changes are written to the
audit log as `compliance-drift` / `compliance-pass`. API clients read it from
`GET /api/v1/requests/<id>/compliance`. VMs provisioned before this change
have no report secret; they still scan and log to the SIEM.

## Targets (Phase 4)

| Target | Image (Packer source) | VM (OpenTofu module) | Quarantine / release | Stop / start |
|---|---|---|---|---|
| `aws-eu-west-1` | `amazon-ebs` → AMI | `aws-vm` | security group swap | `power_state` variable |
| `azure-za-north` | `azure-arm` → Azure Compute Gallery | `azure-vm` | NSG on the NIC | ARM deallocate/start |
| `onprem-vsphere` | `vsphere-clone` → template | `vsphere-vm` | port group on the NIC | vCenter REST power |

Prerequisites, all VERIFY before the first build:

- **Azure**: gallery image definitions `ubuntu-24.04-cis-l1`,
  `rocky-9-cis-l1`, `rhel-8-cis-l1` and `rhel-9-cis-l1` created with `--security-type TrustedLaunch` (the VM module
  enables secure boot and vTPM); encryption at host registered on the
  subscription; the Rocky Marketplace terms accepted for the build
  subscription (`az vm image terms accept --publisher resf ...`); Rocky
  publisher/offer/SKU confirmed.
- **vSphere**: base templates imported from the upstream cloud images (Ubuntu
  cloud image OVA, Rocky GenericCloud, RHEL KVM guest image) with cloud-init's VMware datasource
  (guestinfo); a build port group reachable from the DC runner; quarantine and
  access port groups; an S3-compatible state store (set `AWS_ENDPOINT_URL_S3`
  for the worker).
- **Power adapters**: least-privilege roles, deallocate/start on the Forge
  resource group (Azure), power on/off on the Forge VM folder (vCenter).

Azure requires an admin key for every VM; its private half ends up in OpenTofu
state. The bundle's `forge_cloud_admin_lockdown` role removes that key, revokes
sudo and locks the account at first boot, and asserts nobody but the owner can
sudo.

## Workstation desktop

```sh
ssh -L 3389:127.0.0.1:3389 <user>@<workstation> forge-rdp-password   # prints a one-day password
# then point any RDP client at localhost:3389
```

xrdp listens on 127.0.0.1 only (asserted at provisioning), so the desktop is
reachable only through the certificate-authenticated SSH tunnel. Only the
owner's group may log in; idle sessions disconnect after 15 minutes.

## Adding a catalog module (Phase 5)

```sh
# 1. In the portal (Catalog page) a maintainer downloads the request spec.
# 2. With a local model (ollama pull qwen2.5-coder:14b):
forge-scaffold new -spec terraform-19.forge-spec.yaml -pr
# 3. Reviewers fill the REPLACE checksums from the publisher, check the
#    warnings in the draft PR, and run `make catalog-check` (Molecule). To change anything,
#    edit roles/catalog_<id>/forge-plan.json and run:
forge-scaffold render -dir infra/ansible/provision/roles/catalog_<id>
```

The model's output is only ever a plan; the role comes from a fixed template
(`internal/scaffold/render.go`) that uses `ansible.builtin` modules, checksums
every download, installs into versioned directories under `/opt`, links into
`/usr/local/bin`, and verifies the installed version. Molecule
(`provision/molecule/catalog`) installs each module on Ubuntu 24.04, Rocky 9, RHEL 8 and
RHEL 9 containers (RHEL on Red Hat's UBI images; the PostgreSQL client is
skipped there because UBI has no AppStream modules) and runs it twice to prove a rerun changes nothing. Modules that need
systemd (docker-ce, vscode-server) use `provision/molecule/catalog-systemd`:
privileged containers running systemd, plus a verify step.

## Provisioning bundle (Phase 2)

`ansible/provision/` runs **on each new VM**: cloud-init downloads the signed
bundle, `forge-agent pull` verifies it against the key baked into the image,
then `ansible-playbook -c local site.yml -e @/etc/forge/ansible-vars.json` applies
(server-controlled fields only; requester free text never reaches Ansible):

| Role | What |
|---|---|
| `forge_owner_account` | Owner's account (no password, no keys), principals file listing only `<user>@<request-id>` (certificates work on this VM only), sudo for developers |
| `server_overlay` | Asserts strict CIS state (forwarding off, no dev tooling) |
| `developer_overlay` | EXC-DEV-001..003 exactly, then asserts the *effective* state (`sysctl`, `sshd -T`, `findmnt`, `auditctl`) |
| `workstation_overlay` | XFCE over xrdp bound to 127.0.0.1, reached through the SSH certificate tunnel (EXC-WKS-001) |
| `catalog_*` (7) | Docker (repo key fingerprint checked per family), Python 3.12 + uv, Node.js, PostgreSQL client, Go, kubectl + helm, VS Code Server prerequisites. All four distros |

Rules: `ansible.builtin` modules only (hosts have no extra collections), every
download checksum-pinned in `provision/group_vars/all.yml`, pins must match the
catalog. `go test ./infra` enforces all three. `make bundle` refuses to
publish while any `REPLACE` remains.

Images trust the Vault SSH user CA (`roles/forge_ssh_ca`). Set it up once,
as a Vault admin:

```sh
export VAULT_ADDR=https://vault.internal:8200 && vault login -method=oidc
WRITE=1 make vault-ssh-ca   # mount, CA key (generated in Vault), role, policy; writes the public key
```

It creates the `ssh-client-signer` mount, an Ed25519 CA whose private key
never leaves Vault, the `forge-user` role (user certificates only, 8 h, one
principal of the form `<user>@<request-id>`, so a certificate opens one VM) and a `forge-ssh-signer` policy that can only sign with that role.
Attach the policy to the Forge worker/API Vault identity, commit the changed
`group_vars/all.yml` and `forge.pkr.hcl`, and rebuild images. Re-running is
safe; the CA key is never regenerated.
