.PHONY: build test vet vuln tailor image-lint image-validate image run-temporal run-worker run-api demo

BIN := bin
DISTRO ?= rocky-9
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
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# ---- Image factory (Phase 1) ----------------------------------------------

# Regenerate OpenSCAP tailoring files after changing catalog imageExceptions.
tailor:
	go run ./cmd/forge-imagereg tailor -catalog catalog/catalog.yaml -out infra/oscap

image-lint:
	yamllint -c .yamllint infra/ansible .github
	cd infra/ansible && ansible-lint

image-validate:
	packer init infra/packer
	packer fmt -check infra/packer
	packer validate -syntax-only infra/packer

# Needs AWS credentials, infra/packer/pilot.pkrvars.hcl, and FALCON_CID /
# SIEM_CA_PEM in the environment. Usage: make image DISTRO=ubuntu-24.04
image: build
	packer init infra/packer
	packer build -only='forge-golden.amazon-ebs.$(DISTRO)' -var-file=infra/packer/pilot.pkrvars.hcl infra/packer

# ---- Local dry-run stack (three terminals). Requires the Temporal CLI. -------
run-temporal:
	temporal server start-dev

run-worker:
	FORGE_BACKEND=dryrun go run ./cmd/forge-worker

run-api:
	FORGE_DEV_MODE=1 go run ./cmd/forge-api

demo:
	FORGE_DEV_USER=dev@corp.io go run ./cmd/forgectl apply -f examples/dev-ml-sandbox.yaml -wait
