.PHONY: build test vet vuln staticcheck gosec secrets tailor image-lint image-validate check image image-factory image-register \
	bundle catalog-check builds vault-ssh-ca siem-check preflight baseline-pdf run-temporal run-worker run-api demo

BIN := bin
# Which builds image/image-register run: provider (aws|azure|vsphere) or a
# source from infra/packer/builds.json; empty = all.
ONLY ?=
# FORGE_CALLBACK_KEY must be exported first (same value for api and worker):
#   export FORGE_CALLBACK_KEY=<output of: openssl rand -hex 32>

build:
	go build -o $(BIN)/ ./cmd/...
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN)/linux-amd64/forge-agent ./cmd/forge-agent

test:
	go test ./...

vet:
	go vet ./...

vuln:
	scripts/security-scan.sh vuln

staticcheck:
	scripts/security-scan.sh staticcheck

# Report-only until the findings are triaged: see scripts/security-scan.sh.
gosec:
	scripts/security-scan.sh gosec

secrets:
	scripts/security-scan.sh secrets

# ---- Image factory (Phase 1) ----------------------------------------------

# Regenerate OpenSCAP tailoring files after changing catalog imageExceptions,
# imageAdditions or distro oscapValues.
tailor:
	go run ./cmd/forge-imagereg tailor -catalog catalog/catalog.yaml -out infra/oscap

image-lint:
	yamllint -c .yamllint infra/ansible .github
	cd infra/ansible && ansible-lint

image-validate:
	packer init infra/packer
	packer fmt -check infra/packer
	packer validate -syntax-only infra/packer

# Every pipeline step is a script under scripts/, so it runs the same from a
# laptop, a build VM (deploy/systemd timer) or any CI system. Configuration is
# environment variables: see scripts/image-factory.env.example. DRY_RUN=1
# prints the packer/register/publish commands instead of running them.

# Pre-build checks: go test, tailoring drift, lint, packer validate.
check:
	scripts/check.sh

# List the builds (validated against the catalog).
builds:
	@go run ./cmd/forge-imagereg builds -only '$(ONLY)'

# Build, gate and register. Usage: make image ONLY=vsphere
image:
	scripts/image-build.sh '$(ONLY)'

# What the build VM's timer runs: checks first, then every build it is set up for.
image-factory: check image

# Re-register an earlier build: make image-register IMAGE_VERSION=2026.12.31200 [ONLY=aws]
image-register:
	scripts/image-register.sh '$(ONLY)'

# Build, sign, verify and (if BUNDLE_BUCKET is set) publish the provisioning bundle.
bundle:
	scripts/bundle-publish.sh

# Before merging a catalog branch: make catalog-check [BASE=origin/main]
catalog-check:
	scripts/catalog-check.sh $(BASE)

# One-time, as a Vault admin (vault login first): SSH user CA, signing role and
# policy; WRITE=1 also puts the CA public key into the repo config.
vault-ssh-ca:
	scripts/vault-ssh-ca.sh

# Check the SIEM receiver (TLS, test event, Splunk search); WRITE=1 sets siem_host.
# See deploy/splunk/README.md for the variables.
siem-check:
	scripts/siem-check.sh

# Readiness preflight: what is still missing before UAT or production.
# Sections: repo factory control-plane online (default: the first three);
# on the control-plane host: sudo make preflight SECTIONS="control-plane online".
preflight:
	scripts/preflight.sh $(SECTIONS)

# Hardening baseline review PDF (explained controls + full CIS L1/L2 checklist
# per distro). Downloads the pinned ComplianceAsCode release unless SSG_ZIP is set.
baseline-pdf:
	scripts/baseline-pdf.sh

# ---- Local dry-run stack (three terminals). Requires the Temporal CLI. -------
run-temporal:
	temporal server start-dev

run-worker:
	FORGE_BACKEND=dryrun go run ./cmd/forge-worker

run-api:
	FORGE_DEV_MODE=1 go run ./cmd/forge-api

demo:
	FORGE_DEV_USER=dev@corp.io go run ./cmd/forgectl apply -f examples/dev-ml-sandbox.yaml -wait
