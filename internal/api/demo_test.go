package api_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
	"github.com/WillemKlopper87/secops-vm-forge/internal/api"
	"github.com/WillemKlopper87/secops-vm-forge/internal/artifacts"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/oscap"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/policy"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

// demoWF replays a canned pipeline so the portal can be viewed without Temporal.
type demoWF struct{ fakeWF }

func (d *demoWF) Status(ctx context.Context, id string) (workflow.Status, error) {
	st, _ := d.fakeWF.Status(ctx, id)
	if st.State != workflow.StateReady {
		st.Stage = workflow.StageApproval
		return st, nil
	}
	t0 := time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)
	ev := func(m int, s workflow.Stage, msg string) workflow.Event {
		return workflow.Event{At: t0.Add(time.Duration(m) * time.Minute), Stage: s, Msg: msg}
	}
	st.Stage, st.AID = workflow.StageDone, "8f4c19a2e7b1409d81a2c3d4e5f60011"
	st.SIEMAt = t0.Add(9 * time.Minute)
	st.CIS = &oscap.Score{Pass: true, Percent: 100, Passed: 212, Evaluated: 215, ExceptedFails: []string{"a", "b", "c"}}
	st.VM = &activities.VMInfo{InstanceID: "i-0abc", PrivateIP: "10.20.1.15", FQDN: "dev-ml-sandbox-01.internal.corp"}
	st.Access = &activities.AccessInfo{Method: "ssh-cert", Detail: "ssh -J bastion.internal.corp a-van-der-merwe@dev-ml-sandbox-01.internal.corp"}
	st.Events = []workflow.Event{
		ev(0, workflow.StageApproval, "auto-approved by policy"),
		ev(0, workflow.StageCommit, "committed requests/"+id+".yaml @ 3f9a1c2e7b10"),
		ev(2, workflow.StageInfra, "instance i-0abc up from ami-0123456789abcdef0 (m6i.xlarge)"),
		ev(7, workflow.StageOverlay, "overlay developer_overlay@v1 + 3 catalog modules applied"),
		ev(8, workflow.StageFalcon, "falcon sensor registered, AID 8f4c19a2e7b1…, tags verified"),
		ev(9, workflow.StageSIEM, "nonce indexed in SIEM at 2026-11-25T09:09:00Z"),
		ev(9, workflow.StageCompliance, "CIS L1 100.0% (3 documented exceptions)"),
		ev(10, workflow.StageHandover, "access issued: ssh-cert for a-van-der-merwe"),
		ev(10, workflow.StageDone, "ready and handed over"),
	}
	return st, nil
}

// TestDemoServer serves the portal with seeded data for manual viewing:
//
//	FORGE_DEMO_ADDR=127.0.0.1:8099 FORGE_DEV_USER=a.van.der.merwe@corp.io go test ./internal/api -run TestDemoServer -timeout 0
func TestDemoServer(t *testing.T) {
	addr := os.Getenv("FORGE_DEMO_ADDR")
	if addr == "" {
		t.Skip("set FORGE_DEMO_ADDR to run the demo portal")
	}
	pol, _ := policy.New(context.Background())
	wf := &demoWF{fakeWF{states: map[string]workflow.State{}}}
	st := store.NewMemory()
	s := &api.Server{
		Catalog: testutil.Catalog(t), Images: testutil.Images(t), Policy: pol, Store: st, Workflows: wf,
		Artifacts: artifacts.Dir{Root: t.TempDir()}, Auth: api.DevAuth{DefaultUser: os.Getenv("FORGE_DEV_USER")},
		CallbackKey: key, Quota: func(string) policy.Quota { return policy.Quota{MaxVMs: 5, MaxVCPU: 32} },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	me := api.Identity{Email: os.Getenv("FORGE_DEV_USER"), Team: "dev", Roles: []string{api.RoleRequester}}
	for _, h := range []string{"dev-ml-sandbox-01", "dev-data-etl-03"} {
		sp := testutil.DevSpec()
		sp.Hostname = h
		id, _, err := s.Submit(context.Background(), me, sp)
		if err != nil {
			t.Fatal(err)
		}
		wf.set(id, workflow.StateReady)
		// Weekly scans: the first VM passes, the second has drifted.
		rep := store.HostCompliance{RequestID: id, ScannedAt: time.Now().Add(-2 * 24 * time.Hour), ReceivedAt: time.Now(),
			Result: "pass", Percent: 100, Passed: 212, Evaluated: 215, NotApplicable: 61, Excepted: 3}
		if h == "dev-data-etl-03" {
			rep.ScannedAt = time.Now().Add(-9 * 24 * time.Hour)
			_, _ = st.RecordCompliance(context.Background(), rep)
			rep.ScannedAt, rep.Result, rep.Percent, rep.Passed = time.Now().Add(-2*24*time.Hour), "drift", 99.1, 210
			rep.Failed = []string{"xccdf_org.ssgproject.content_rule_sshd_disable_root_login", "xccdf_org.ssgproject.content_rule_sysctl_net_ipv4_ip_forward"}
			rep.Reason = "2 rule(s) failed outside the Exceptions Register"
		}
		if _, err := st.RecordCompliance(context.Background(), rep); err != nil {
			t.Fatal(err)
		}
	}
	srv := serverSpec()
	if _, _, err := s.Submit(context.Background(), me, srv); err != nil {
		t.Fatal(err)
	}
	_ = manifest.TierTeamLead
	t.Logf("demo portal on http://%s", addr)
	if err := http.ListenAndServe(addr, s.Handler()); err != nil {
		t.Fatal(err)
	}
}
