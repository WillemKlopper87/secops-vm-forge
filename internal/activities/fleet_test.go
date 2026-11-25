package activities_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.temporal.io/sdk/testsuite"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/falcon"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/siem"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

type fleetFakes struct {
	mu        sync.Mutex
	falconOff map[string]bool // hostname -> sensor silent
	siemOff   map[string]bool
	apiDown   bool
	notes     []string
}

func (f *fleetFakes) FindByHostname(_ context.Context, h string, _ time.Time) ([]falcon.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.apiDown {
		return nil, errors.New("falcon 503")
	}
	if f.falconOff[h] {
		return nil, nil
	}
	return []falcon.Device{{AID: "a", Hostname: h, LastSeen: time.Now()}}, nil
}

func (f *fleetFakes) FindNonce(context.Context, string, string, string) (siem.Hit, error) {
	return siem.Hit{}, nil
}

func (f *fleetFakes) LastEvent(_ context.Context, h string, _ time.Time) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.siemOff[h] {
		return time.Time{}, siem.ErrNotFound
	}
	return time.Now(), nil
}

func (f *fleetFakes) Notify(_ context.Context, to, subject, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notes = append(f.notes, to+": "+subject)
	return nil
}

func (f *fleetFakes) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.notes
	f.notes = nil
	return n
}

func TestCheckFleet(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	t0 := time.Now().Add(-time.Hour)
	for i, h := range []string{"dev-ok-01", "dev-nofalcon-01", "dev-nosiem-01", "dev-stopped-01", "dev-provisioning-01"} {
		id := "req-" + h
		if err := st.Create(ctx, store.Record{RequestID: id, Owner: "o@x", Hostname: h, Role: "developer", Tier: "auto-approved", VCPU: 2, CreatedAt: t0.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if h != "dev-provisioning-01" {
			st.MarkReady(ctx, id, t0)
		}
	}
	st.SetStopped(ctx, "req-dev-stopped-01", true)

	f := &fleetFakes{falconOff: map[string]bool{"dev-nofalcon-01": true, "dev-stopped-01": true, "dev-provisioning-01": true},
		siemOff: map[string]bool{"dev-nosiem-01": true}}
	acts := &activities.Activities{FalconGate: &falcon.Gate{API: f}, SIEM: f, Notify: f, Records: st}

	var ts testsuite.WorkflowTestSuite
	env := ts.NewTestActivityEnvironment()
	env.RegisterActivity(acts)
	run := func() activities.FleetReport {
		t.Helper()
		v, err := env.ExecuteActivity(acts.CheckFleet)
		if err != nil {
			t.Fatal(err)
		}
		var rep activities.FleetReport
		v.Get(&rep)
		return rep
	}

	rep := run()
	if rep.Checked != 3 || rep.Unhealthy != 2 || rep.Changed != 2 {
		t.Fatalf("first run: %+v (stopped and not-yet-ready VMs must be skipped)", rep)
	}
	notes := strings.Join(f.take(), "\n")
	if !strings.Contains(notes, "dev-nofalcon-01 UNHEALTHY") || !strings.Contains(notes, "dev-nosiem-01 UNHEALTHY") || strings.Contains(notes, "dev-ok-01") {
		t.Fatalf("notifications: %s", notes)
	}
	h, _ := st.Health(ctx, []string{"req-dev-nosiem-01"})
	if !strings.Contains(h["req-dev-nosiem-01"].Reason, "no SIEM events") || h["req-dev-nosiem-01"].FalconLastSeen.IsZero() {
		t.Fatalf("health record: %+v", h)
	}

	if rep := run(); rep.Changed != 0 || len(f.take()) != 0 {
		t.Fatalf("second run must not repeat alerts: %+v", rep)
	}

	f.mu.Lock()
	f.siemOff = map[string]bool{}
	f.mu.Unlock()
	run()
	if notes := f.take(); len(notes) != 1 || !strings.Contains(notes[0], "dev-nosiem-01 recovered") {
		t.Fatalf("recovery: %v", notes)
	}

	// API outage: hosts are skipped, never flipped to unhealthy.
	f.mu.Lock()
	f.apiDown = true
	f.mu.Unlock()
	if rep := run(); rep.Skipped != 3 || rep.Changed != 0 || len(f.take()) != 0 {
		t.Fatalf("outage: %+v", rep)
	}
	h, _ = st.Health(ctx, []string{"req-dev-ok-01"})
	if !h["req-dev-ok-01"].Healthy {
		t.Fatal("an API outage must not mark hosts unhealthy")
	}
}
