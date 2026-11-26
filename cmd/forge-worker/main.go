// Command forge-worker runs the Temporal workflows and activities.
//
// Environment:
//
//	FORGE_BACKEND       "dryrun" (default) or "real"
//	FORGE_CALLBACK_KEY  hex HMAC key shared with forge-api
//	TEMPORAL_ADDRESS    Temporal frontend (default localhost:7233)
//
// dryrun only:  FORGE_CALLBACK_URL, FORGE_ARTIFACT_DIR
// real only:    FORGE_WORKER_CONFIG (see deploy/worker.example.yaml) plus
//
//	FALCON_CLIENT_ID, FALCON_CLIENT_SECRET, SIEM_TOKEN, VAULT_TOKEN, NOTIFY_WEBHOOK_URL,
//	FORGE_DATABASE_URL (same database as forge-api; frees hostnames/quota when requests end)
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
	"github.com/WillemKlopper87/secops-vm-forge/internal/artifacts"
	"github.com/WillemKlopper87/secops-vm-forge/internal/config"
	"github.com/WillemKlopper87/secops-vm-forge/internal/dryrun"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/falcon"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/siem"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gitops"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/azurevm"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/falconapi"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/siemapi"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/vaultssh"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/vspherevm"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/webhook"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/provision"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("forge-worker exited", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	key, err := config.CallbackKey()
	if err != nil {
		return err
	}

	// Validate real-backend config before connecting to anything.
	backend := config.Env("FORGE_BACKEND", "dryrun")
	var acts *activities.Activities
	switch backend {
	case "real":
		if acts, err = realActivities(log, key); err != nil {
			return err
		}
	case "dryrun":
	default:
		return errors.New("FORGE_BACKEND must be dryrun or real")
	}

	topts, mTLS, err := config.TemporalOptions()
	if err != nil {
		return err
	}
	if !mTLS {
		log.Warn("Temporal connection without mutual TLS: anything that can reach it can signal workflows; set TEMPORAL_TLS_CA/CERT/KEY")
	}
	tc, err := client.Dial(topts)
	if err != nil {
		return err
	}
	defer tc.Close()
	if backend == "dryrun" {
		acts = dryrunActivities(log, key, tc)
	}

	w := worker.New(tc, workflow.TaskQueue, worker.Options{})
	w.RegisterWorkflow(workflow.ProvisionVM)
	w.RegisterWorkflow(workflow.Lease)
	w.RegisterWorkflow(workflow.FleetHealth)
	if backend == "real" {
		startFleetHealth(log, tc)
	}
	w.RegisterActivity(acts)
	log.Info("forge-worker started", "taskQueue", workflow.TaskQueue)
	return w.Run(worker.InterruptCh())
}

func dryrunActivities(log *slog.Logger, key []byte, tc client.Client) *activities.Activities {
	log.Warn("DRY-RUN backends: no real infrastructure, Falcon or SIEM is touched")
	art := artifacts.Dir{Root: config.Env("FORGE_ARTIFACT_DIR", "var/artifacts")}
	host := &dryrun.Host{
		Log:   log,
		Delay: 3 * time.Second,
		PutArtifact: func(ctx context.Context, id, name string, data []byte) error {
			return art.Put(ctx, id, name, bytesReader(data))
		},
		// Simulates the VM: in real life forge-agent POSTs to forge-api,
		// which signals the workflow after verifying the token.
		Callback: func(ctx context.Context, id string, cb activities.HostCallback) error {
			return tc.SignalWorkflow(ctx, id, "", workflow.SignalCallback, cb)
		},
	}
	return &activities.Activities{
		Config: activities.Config{
			CallbackKey:     key,
			CallbackBaseURL: config.Env("FORGE_CALLBACK_URL", "http://127.0.0.1:8080/api/v1/callback"),
			BundleURL:       "https://artifacts.invalid/forge/bundle-dryrun.tar.gz",
			BundleCommit:    "dryrun",
		},
		Artifacts:   art,
		Git:         dryrun.Git{Log: log},
		Infra:       host,
		FalconGate:  &falcon.Gate{API: host},
		FalconAdmin: host,
		SIEM:        host,
		Access:      dryrun.Access{},
		Notify:      dryrun.Notifier{Log: log},
	}
}

func realActivities(log *slog.Logger, key []byte) (*activities.Activities, error) {
	path := os.Getenv("FORGE_WORKER_CONFIG")
	if path == "" {
		return nil, errors.New("FORGE_WORKER_CONFIG is required for the real backend")
	}
	c, sec, err := config.LoadWorkerConfig(path)
	if err != nil {
		return nil, err
	}
	fc := &falconapi.Client{BaseURL: c.Falcon.BaseURL, ClientID: sec.FalconClientID, ClientSecret: sec.FalconClientSecret}
	var searcher siem.Searcher
	switch c.SIEM.Type {
	case "splunk":
		searcher = &siemapi.Splunk{BaseURL: c.SIEM.URL, Token: sec.SIEMToken, Index: c.SIEM.Index}
	case "elastic":
		searcher = &siemapi.Elastic{BaseURL: c.SIEM.URL, APIKey: sec.SIEMToken, Index: c.SIEM.Index}
	}
	signer := &vaultssh.Signer{Addr: c.Vault.Addr, Mount: c.Vault.Mount, Role: c.Vault.Role, Token: sec.VaultToken}
	var records activities.Records
	if url := os.Getenv("FORGE_DATABASE_URL"); url != "" {
		pg, err := store.OpenPostgres(context.Background(), url)
		if err != nil {
			return nil, err
		}
		records = pg
	} else {
		log.Warn("FORGE_DATABASE_URL not set: ended requests keep holding their hostname and quota")
	}
	targets := c.Targets
	log.Info("real backends configured", "targets", len(targets), "siem", c.SIEM.Type, "bundle", c.Bundle.Commit)
	return &activities.Activities{
		Config: activities.Config{
			CallbackKey:     key,
			CallbackBaseURL: c.CallbackBaseURL,
			BundleURL:       c.Bundle.URL,
			BundleCommit:    c.Bundle.Commit,
		},
		Artifacts: artifacts.Dir{Root: c.ArtifactDir},
		Git:       &gitops.LocalGit{RepoDir: c.GitRepo, Push: c.GitPush},
		Infra: &provision.Tofu{Binary: c.Tofu.Binary, ModulesDir: c.Tofu.ModulesDir, WorkRoot: c.Tofu.WorkRoot, Targets: targets,
			Power: map[string]provision.PowerController{
				"azure":   &azurevm.Client{TenantID: sec.AzureTenantID, ClientID: sec.AzureClientID, ClientSecret: sec.AzureClientSecret},
				"vsphere": &vspherevm.Client{Server: sec.VSphereServer, User: sec.VSphereUser, Password: sec.VSpherePassword},
			}},
		FalconGate:  &falcon.Gate{API: fc},
		FalconAdmin: fc,
		SIEM:        searcher,
		Access: vaultssh.Issuer{Signer: signer, BastionFor: func(r manifest.Resolved) string {
			return targets[r.Spec.Target].Bastion
		}},
		Notify:  webhook.Notifier{URL: sec.WebhookURL},
		Records: records,
	}, nil
}

// startFleetHealth ensures the hourly cron workflow exists (idempotent: an
// already-running cron is left alone).
func startFleetHealth(log *slog.Logger, tc client.Client) {
	_, err := tc.ExecuteWorkflow(context.Background(), client.StartWorkflowOptions{
		ID: workflow.FleetHealthID, TaskQueue: workflow.TaskQueue, CronSchedule: workflow.FleetHealthSchedule,
	}, workflow.FleetHealth)
	var started *serviceerror.WorkflowExecutionAlreadyStarted
	switch {
	case err == nil:
		log.Info("fleet health cron started", "schedule", workflow.FleetHealthSchedule)
	case errors.As(err, &started):
	default:
		log.Error("fleet health cron not started", "err", err)
	}
}
