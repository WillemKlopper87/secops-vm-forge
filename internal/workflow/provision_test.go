package workflow_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
	"github.com/WillemKlopper87/secops-vm-forge/internal/artifacts"
	"github.com/WillemKlopper87/secops-vm-forge/internal/dryrun"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/falcon"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

type fakeRecords struct {
	mu    sync.Mutex
	calls []string
	ready []string
}

func (f *fakeRecords) Deactivate(_ context.Context, id, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, id+":"+reason)
	return nil
}

func (f *fakeRecords) MarkReady(_ context.Context, id string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ready = append(f.ready, id)
	return nil
}
func (f *fakeRecords) SetStopped(context.Context, string, bool) error             { return nil }
func (f *fakeRecords) List(context.Context, store.Filter) ([]store.Record, error) { return nil, nil }
func (f *fakeRecords) RecordHealth(context.Context, store.HostHealth) (bool, error) {
	return false, nil
}

var records = &fakeRecords{}

type dupHosts struct{}

func (dupHosts) FindByHostname(_ context.Context, h string, _ time.Time) ([]falcon.Device, error) {
	return []falcon.Device{{AID: "a1", Hostname: h}, {AID: "a2", Hostname: h}}, nil
}

func setup(t *testing.T, tier string, falconAPI falcon.HostAPI) (*testsuite.TestWorkflowEnvironment, manifest.Resolved) {
	t.Helper()
	req := manifest.Request{
		Metadata: manifest.Metadata{RequestID: "req-test-1", Owner: "dev@corp.io", ApprovalTier: tier},
		Spec:     testutil.DevSpec(),
	}
	r, err := manifest.Resolve(context.Background(), req, testutil.Catalog(t), testutil.Images(t))
	if err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	art := artifacts.Dir{Root: t.TempDir()}
	// The host's ARF upload normally arrives via forge-api's callback handler.
	if err := art.Put(context.Background(), r.Metadata.RequestID, "arf.xml",
		bytes.NewReader(dryrun.SampleARF(r.Resolution.AllowedFailRules))); err != nil {
		t.Fatal(err)
	}
	host := &dryrun.Host{
		Log:         log,
		Delay:       time.Hour, // the async simulated callback never matters in tests
		PutArtifact: func(context.Context, string, string, []byte) error { return nil },
		Callback:    func(context.Context, string, activities.HostCallback) error { return nil },
	}
	if falconAPI == nil {
		falconAPI = host
	}
	acts := &activities.Activities{
		Config:      activities.Config{CallbackKey: bytes.Repeat([]byte{1}, 32), CallbackBaseURL: "https://forge/cb"},
		Git:         dryrun.Git{Log: log},
		Infra:       host,
		FalconGate:  &falcon.Gate{API: falconAPI},
		FalconAdmin: host,
		SIEM:        host,
		Artifacts:   art,
		Access:      dryrun.Access{},
		Notify:      dryrun.Notifier{Log: log},
		Records:     records,
	}
	records.mu.Lock()
	records.calls, records.ready = nil, nil
	records.mu.Unlock()

	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(workflow.ProvisionVM)
	env.RegisterWorkflow(workflow.Lease)
	env.RegisterActivity(acts)
	env.OnWorkflow(workflow.Lease, mock.Anything, mock.Anything).Return(nil)
	return env, r
}

func result(t *testing.T, env *testsuite.TestWorkflowEnvironment) workflow.Status {
	t.Helper()
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	var st workflow.Status
	if err := env.GetWorkflowResult(&st); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	return st
}

func TestHappyPath(t *testing.T) {
	env, r := setup(t, manifest.TierAutoApproved, nil)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(workflow.SignalCallback, activities.HostCallback{AnsibleRC: 0})
	}, 5*time.Minute)
	env.ExecuteWorkflow(workflow.ProvisionVM, workflow.ProvisionInput{Resolved: r})

	st := result(t, env)
	if st.State != workflow.StateReady || st.AID == "" || st.CIS == nil || !st.CIS.Pass || st.Access == nil {
		t.Fatalf("unexpected status: %+v", st)
	}
	if len(records.calls) != 0 {
		t.Errorf("a ready VM must stay active, got %v", records.calls)
	}
	if len(records.ready) != 1 {
		t.Errorf("handover must start fleet health checks, got %v", records.ready)
	}
	if len(st.CIS.ExceptedFails) != 3 {
		t.Errorf("expected 3 documented developer exceptions, got %v", st.CIS.ExceptedFails)
	}
}

func TestRejectedApproval(t *testing.T) {
	env, r := setup(t, manifest.TierTeamLead, nil)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(workflow.SignalApproval, workflow.Approval{Approved: false, By: "lead@corp.io", Reason: "use a dev VM"})
	}, time.Hour)
	env.ExecuteWorkflow(workflow.ProvisionVM, workflow.ProvisionInput{Resolved: r})

	if st := result(t, env); st.State != workflow.StateRejected || st.VM != nil {
		t.Fatalf("expected rejection before any infra, got %+v", st)
	}
	if len(records.calls) != 1 || records.calls[0] != "req-test-1:rejected" {
		t.Fatalf("rejected request not marked inactive: %v", records.calls)
	}
}

func TestNoCallbackQuarantinesThenDestroys(t *testing.T) {
	env, r := setup(t, manifest.TierAutoApproved, nil)
	env.ExecuteWorkflow(workflow.ProvisionVM, workflow.ProvisionInput{Resolved: r})
	if st := result(t, env); st.State != workflow.StateDestroyed {
		t.Fatalf("expected destroyed after quarantine timeout, got %s", st.State)
	}
	if len(records.calls) != 1 || records.calls[0] != "req-test-1:destroyed after quarantine" {
		t.Fatalf("destroyed request not marked inactive: %v", records.calls)
	}
}

func TestDuplicateAIDIsFatal(t *testing.T) {
	env, r := setup(t, manifest.TierAutoApproved, dupHosts{})
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(workflow.SignalCallback, activities.HostCallback{AnsibleRC: 0})
	}, 5*time.Minute)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(workflow.SignalQuarantine, workflow.QuarantineDecision{Action: "destroy", By: "secops@corp.io"})
	}, time.Hour)
	env.ExecuteWorkflow(workflow.ProvisionVM, workflow.ProvisionInput{Resolved: r})

	st := result(t, env)
	if st.State != workflow.StateDestroyed || st.AID != "" {
		t.Fatalf("expected destroyed without AID, got %+v", st)
	}
}
