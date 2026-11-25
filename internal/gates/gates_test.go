package gates_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/dryrun"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/falcon"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/oscap"
)

type fakeHosts []falcon.Device

func (f fakeHosts) FindByHostname(context.Context, string, time.Time) ([]falcon.Device, error) {
	return f, nil
}

func TestFalconGate(t *testing.T) {
	want := []string{"forge/role/developer", "forge/req/req-1"}
	ok := falcon.Device{AID: "aid1", Tags: []string{"SensorGroupingTags/forge/role/developer", "SensorGroupingTags/forge/req/req-1"}}

	if aid, err := (&falcon.Gate{API: fakeHosts{ok}}).Verify(context.Background(), "h", want); err != nil || aid != "aid1" {
		t.Fatalf("expected pass, got %q %v", aid, err)
	}
	if _, err := (&falcon.Gate{API: fakeHosts{}}).Verify(context.Background(), "h", want); !errors.Is(err, falcon.ErrNotReady) {
		t.Fatalf("no device: want ErrNotReady, got %v", err)
	}
	partial := falcon.Device{AID: "aid1", Tags: []string{"SensorGroupingTags/forge/role/developer"}}
	if _, err := (&falcon.Gate{API: fakeHosts{partial}}).Verify(context.Background(), "h", want); !errors.Is(err, falcon.ErrNotReady) {
		t.Fatalf("missing tag: want ErrNotReady, got %v", err)
	}
	dup := fakeHosts{ok, {AID: "aid2", Tags: ok.Tags}}
	if _, err := (&falcon.Gate{API: dup}).Verify(context.Background(), "h", want); !errors.Is(err, falcon.ErrDuplicateAID) {
		t.Fatalf("duplicate: want ErrDuplicateAID, got %v", err)
	}
}

func TestOSCAPExceptions(t *testing.T) {
	allowed := []string{"rule_ip_forward"}
	s, err := oscap.Evaluate(bytes.NewReader(dryrun.SampleARF(allowed)), allowed)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Pass || len(s.ExceptedFails) != 1 || s.Percent != 100 {
		t.Fatalf("expected pass with 1 excepted fail, got %+v", s)
	}

	// Same results, but the exception is not in this role's register -> fail.
	s, err = oscap.Evaluate(bytes.NewReader(dryrun.SampleARF(allowed)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Pass || len(s.Failed) != 1 {
		t.Fatalf("expected failure, got %+v", s)
	}

	if _, err := oscap.Evaluate(strings.NewReader("<empty/>"), nil); err == nil {
		t.Fatal("expected error for ARF with no results")
	}
}
