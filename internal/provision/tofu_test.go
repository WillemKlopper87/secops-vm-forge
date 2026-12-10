package provision

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
)

// When FORGE_FAKE_TOFU is set, the test binary itself acts as `tofu`: it logs
// each invocation (with the current tfvars) and prints a canned output.
func TestMain(m *testing.M) {
	if log := os.Getenv("FORGE_FAKE_TOFU"); log != "" {
		f, _ := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		vars, _ := os.ReadFile("forge.auto.tfvars.json")
		var v struct{ AccessMode, PowerState string }
		var raw map[string]any
		json.Unmarshal(vars, &raw)
		v.AccessMode, _ = raw["access_mode"].(string)
		v.PowerState, _ = raw["power_state"].(string)
		fmt.Fprintf(f, "%s access=%s power=%s\n", os.Args[1], v.AccessMode, v.PowerState)
		f.Close()
		if os.Args[1] == "output" {
			fmt.Print(`{"instance_id":"i-0abc","private_ip":"10.0.0.5","fqdn":"dev-ml-sandbox-01.internal.corp"}`)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func resolved(t *testing.T) manifest.Resolved {
	req := manifest.Request{Metadata: manifest.Metadata{RequestID: "req-20261125-abc123", Owner: "dev@corp.io"}, Spec: testutil.DevSpec()}
	r, err := manifest.Resolve(context.Background(), req, testutil.Catalog(t), testutil.Images(t))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLifecycleIsVariableChanges(t *testing.T) {
	self, _ := os.Executable()
	log := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("FORGE_FAKE_TOFU", log)
	tf := &Tofu{
		Binary: self, ModulesDir: t.TempDir(), WorkRoot: t.TempDir(),
		Targets: map[string]TargetConfig{"aws-eu-west-1": {Provider: "aws",
			Module:  map[string]any{"region": "eu-west-1", "subnet_id": "subnet-1", "quarantine_sg_id": "sg-q", "access_sg_ids": []any{"sg-a"}, "kms_key_id": "k"},
			Backend: Backend{Type: "s3", Config: map[string]string{"bucket": "b", "region": "eu-west-1"}}}},
	}
	r := resolved(t)
	ctx := context.Background()

	vm, err := tf.Apply(ctx, r, []byte("#cloud-config\n"))
	if err != nil {
		t.Fatal(err)
	}
	if vm.InstanceID != "i-0abc" {
		t.Fatalf("vm = %+v", vm)
	}
	for _, op := range []func() error{
		func() error { return tf.Release(ctx, r, vm) },
		func() error { return tf.Stop(ctx, r, vm) },
		func() error { return tf.Start(ctx, r, vm) },
		func() error { return tf.Isolate(ctx, r, vm) },
		func() error { return tf.Destroy(ctx, r, vm) },
	} {
		if err := op(); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(log)
	var applies []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(l, "apply") || strings.HasPrefix(l, "destroy") {
			applies = append(applies, l)
		}
	}
	want := []string{
		"apply access=quarantine power=running", // new VMs always start isolated
		"apply access=released power=running",
		"apply access=released power=stopped", // stop keeps access mode
		"apply access=released power=running",
		"apply access=quarantine power=running",
		"destroy access=quarantine power=running",
	}
	if strings.Join(applies, "|") != strings.Join(want, "|") {
		t.Fatalf("got\n  %s\nwant\n  %s", strings.Join(applies, "\n  "), strings.Join(want, "\n  "))
	}
	ud, _ := os.ReadFile(filepath.Join(tf.WorkRoot, r.Metadata.RequestID, "user-data.yaml"))
	if string(ud) != "#cloud-config\n" {
		t.Error("later operations must not overwrite the original user-data")
	}
}

func TestLostWorkdirFailsClosed(t *testing.T) {
	if st := currentState(t.TempDir()); st.AccessMode != accessQuarantine {
		t.Fatalf("missing state should assume quarantine, got %+v", st)
	}
}

func TestRejectsUnknownTargetAndUnsafeID(t *testing.T) {
	tf := &Tofu{WorkRoot: t.TempDir(), Targets: map[string]TargetConfig{}}
	r := resolved(t)
	if _, err := tf.Apply(context.Background(), r, nil); err == nil {
		t.Fatal("unknown target accepted")
	}
	r.Metadata.RequestID = "../../etc"
	if _, err := tf.workdir(r); err == nil {
		t.Fatal("path traversal in request ID accepted")
	}
}

type fakePower struct{ calls []string }

func (f *fakePower) Stop(_ context.Context, id string) error {
	f.calls = append(f.calls, "stop "+id)
	return nil
}
func (f *fakePower) Start(_ context.Context, id string) error {
	f.calls = append(f.calls, "start "+id)
	return nil
}

func TestPowerControllerUsedWhereProviderCannot(t *testing.T) {
	self, _ := os.Executable()
	log := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("FORGE_FAKE_TOFU", log)
	pw := &fakePower{}
	tf := &Tofu{
		Binary: self, ModulesDir: t.TempDir(), WorkRoot: t.TempDir(),
		Targets: map[string]TargetConfig{"azure-za-north": {Provider: "azure",
			Module:  map[string]any{"subscription_id": "s"},
			Backend: Backend{Type: "azurerm", Config: map[string]string{"container_name": "tfstate"}}}},
		Power: map[string]PowerController{"azure": pw},
	}
	r := resolved(t)
	r.Spec.Target, r.Resolution.Provider = "azure-za-north", "azure"
	vm, err := tf.Apply(context.Background(), r, []byte("#cloud-config\n"))
	if err != nil {
		t.Fatal(err)
	}
	main, _ := os.ReadFile(filepath.Join(tf.WorkRoot, r.Metadata.RequestID, "main.tf"))
	if !strings.Contains(string(main), `backend "azurerm"`) || !strings.Contains(string(main), `provider "azurerm"`) {
		t.Fatalf("root module not generated for azure:\n%s", main)
	}
	before, _ := os.ReadFile(log)
	if err := tf.Stop(context.Background(), r, vm); err != nil {
		t.Fatal(err)
	}
	if err := tf.Start(context.Background(), r, vm); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(log)
	if string(before) != string(after) {
		t.Error("stop/start on azure must not run tofu")
	}
	if strings.Join(pw.calls, ",") != "stop i-0abc,start i-0abc" {
		t.Fatalf("power calls: %v", pw.calls)
	}

	// Catalog/worker provider mismatch is caught before anything runs.
	r.Resolution.Provider = "aws"
	if _, err := tf.Apply(context.Background(), r, nil); err == nil || !strings.Contains(err.Error(), "in the catalog") {
		t.Fatalf("provider mismatch: %v", err)
	}
}

func TestCostCenterBecomesATag(t *testing.T) {
	self, _ := os.Executable()
	t.Setenv("FORGE_FAKE_TOFU", filepath.Join(t.TempDir(), "calls.log"))
	tf := &Tofu{
		Binary: self, ModulesDir: t.TempDir(), WorkRoot: t.TempDir(),
		Targets: map[string]TargetConfig{"aws-eu-west-1": {Provider: "aws",
			Module:  map[string]any{"region": "eu-west-1"},
			Backend: Backend{Type: "s3", Config: map[string]string{"bucket": "b", "region": "eu-west-1"}}}},
	}
	tagsOf := func(r manifest.Resolved) map[string]string {
		t.Helper()
		if _, err := tf.Apply(context.Background(), r, nil); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(tf.WorkRoot, r.Metadata.RequestID, "forge.auto.tfvars.json"))
		if err != nil {
			t.Fatal(err)
		}
		var v struct{ Tags map[string]string }
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		return v.Tags
	}

	r := resolved(t)
	r.Spec.CostCenter = "CC#4410/eng"
	if got := tagsOf(r)["forge-cost-center"]; got != "CC-4410/eng" {
		t.Fatalf("forge-cost-center = %q, want CC-4410/eng (# is not a valid AWS tag character)", got)
	}

	r = resolved(t)
	r.Metadata.RequestID = "req-20261125-nocc01"
	r.Spec.CostCenter = ""
	if _, ok := tagsOf(r)["forge-cost-center"]; ok {
		t.Fatal("no cost center was given, so there should be no forge-cost-center tag")
	}
}
