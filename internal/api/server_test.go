package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/api"
	"github.com/WillemKlopper87/secops-vm-forge/internal/artifacts"
	"github.com/WillemKlopper87/secops-vm-forge/internal/callbacktoken"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/vaultssh"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/policy"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

type fakeWF struct {
	mu      sync.Mutex
	started []manifest.Resolved
	signals []string
	states  map[string]workflow.State
	failSig int // the next failSig Signal calls fail (outage)
}

func (f *fakeWF) Start(_ context.Context, r manifest.Resolved) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, r)
	st := workflow.StateRunning
	if r.Metadata.ApprovalTier != manifest.TierAutoApproved {
		st = workflow.StateWaiting
	}
	f.states[r.Metadata.RequestID] = st
	return nil
}

func (f *fakeWF) Status(_ context.Context, id string) (workflow.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return workflow.Status{RequestID: id, State: f.states[id]}, nil
}

func (f *fakeWF) Signal(_ context.Context, id, sig string, _ any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSig > 0 {
		f.failSig--
		return errors.New("temporal unavailable")
	}
	f.signals = append(f.signals, id+":"+sig)
	return nil
}

func (f *fakeWF) set(id string, st workflow.State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states[id] = st
}

var key = bytes.Repeat([]byte{9}, 32)

type env struct {
	ts    *httptest.Server
	wf    *fakeWF
	store *store.Memory
}

func newServer(t *testing.T, opts ...func(*api.Server)) env {
	t.Helper()
	pol, err := policy.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e := env{wf: &fakeWF{states: map[string]workflow.State{}}, store: store.NewMemory()}
	s := &api.Server{
		Catalog: testutil.Catalog(t), Images: testutil.Images(t), Policy: pol,
		Store: e.store, Workflows: e.wf, Artifacts: artifacts.Dir{Root: t.TempDir()},
		Auth: api.DevAuth{}, CallbackKey: key,
		Quota: func(string) policy.Quota { return policy.Quota{MaxVMs: 3, MaxVCPU: 16} },
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, o := range opts {
		o(s)
	}
	e.ts = httptest.NewServer(s.Handler())
	t.Cleanup(e.ts.Close)
	return e
}

// who is a dev-mode identity: user, comma-separated roles and teams.
type who struct{ user, roles, teams string }

var (
	anon       = who{}
	devA       = who{"a.van.der.merwe@corp.io", "", "pay"}
	devB       = who{"b@corp.io", "", "data"}
	payLead    = who{"lead@corp.io", "approver", "pay"}
	dataLead   = who{"data-lead@corp.io", "approver", "data"}
	secops     = who{"secops@corp.io", "secops", "sec"}
	serverSpec = func() manifest.Spec {
		s := testutil.DevSpec()
		s.Role, s.Hostname, s.TicketRef, s.Modules = "server", "srv-payments-01", "CHG-1", nil
		return s
	}
)

func (e env) do(t *testing.T, w who, method, path string, body any, hdr ...string) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, e.ts.URL+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if w.user != "" {
		req.Header.Set("X-Forge-Dev-User", w.user)
		req.Header.Set("X-Forge-Dev-Roles", w.roles)
		req.Header.Set("X-Forge-Dev-Teams", w.teams)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e env) submit(t *testing.T, w who, spec manifest.Spec) string {
	t.Helper()
	code, out := e.do(t, w, "POST", "/api/v1/requests", spec)
	if code != http.StatusCreated {
		t.Fatalf("submit: %d %v", code, out)
	}
	return out["requestId"].(string)
}

func TestSubmitVisibilityAndInput(t *testing.T) {
	e := newServer(t)
	if code, _ := e.do(t, anon, "POST", "/api/v1/requests", testutil.DevSpec()); code != http.StatusUnauthorized {
		t.Fatalf("anonymous submit: %d", code)
	}
	id := e.submit(t, devA, testutil.DevSpec())
	if len(e.wf.started) != 1 || e.wf.started[0].Metadata.Owner != devA.user || e.wf.started[0].Metadata.Team != "pay" {
		t.Fatal("workflow not started with server-side owner and team")
	}
	if code, _ := e.do(t, devA, "POST", "/api/v1/requests", testutil.DevSpec()); code != http.StatusConflict {
		t.Fatalf("duplicate hostname: %d", code)
	}
	if code, _ := e.do(t, devB, "GET", "/api/v1/requests/"+id, nil); code != http.StatusNotFound {
		t.Fatalf("other user read: %d", code)
	}
	if code, _ := e.do(t, dataLead, "GET", "/api/v1/requests/"+id, nil); code != http.StatusNotFound {
		t.Fatalf("approver of another team read: %d", code)
	}
	for _, w := range []who{devA, payLead, secops} {
		if code, _ := e.do(t, w, "GET", "/api/v1/requests/"+id, nil); code != http.StatusOK {
			t.Fatalf("%s should see the request: %d", w.user, code)
		}
	}
	if code, _ := e.do(t, devA, "POST", "/api/v1/requests/preview", map[string]any{"owner": "ceo@corp.io"}); code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", code)
	}
	if code, out := e.do(t, devA, "POST", "/api/v1/requests/"+id+"/approval", map[string]any{"approved": true}); code != http.StatusForbidden {
		t.Fatalf("self-approval of auto-approved request: %d %v", code, out)
	}
	if code, out := e.do(t, payLead, "POST", "/api/v1/requests/"+id+"/approval", map[string]any{"approved": true}); code != http.StatusConflict {
		t.Fatalf("approving an auto-approved request: %d %v", code, out)
	}
}

func TestTeamScopedApprovals(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, serverSpec()) // team-lead-review, team pay

	cases := []struct {
		w    who
		body map[string]any
		want int
	}{
		{devA, map[string]any{"approved": true}, http.StatusForbidden},      // own request
		{devB, map[string]any{"approved": true}, http.StatusNotFound},       // can't even see it
		{dataLead, map[string]any{"approved": true}, http.StatusNotFound},   // approver, wrong team
		{payLead, map[string]any{"approved": false}, http.StatusBadRequest}, // reject needs a reason
		{payLead, map[string]any{"approved": true, "reason": "ok"}, http.StatusAccepted},
	}
	for _, c := range cases {
		if code, out := e.do(t, c.w, "POST", "/api/v1/requests/"+id+"/approval", c.body); code != c.want {
			t.Errorf("%s %v: got %d %v, want %d", c.w.user, c.body, code, out, c.want)
		}
	}

	// Pending queue: pay lead sees it while waiting; data lead doesn't.
	_, out := e.do(t, payLead, "GET", "/api/v1/requests", nil)
	_ = out
	code, list := e.doList(t, payLead, "/api/v1/approvals")
	if code != http.StatusOK || len(list) != 1 {
		t.Fatalf("pay lead queue: %d %v", code, list)
	}
	if _, list := e.doList(t, dataLead, "/api/v1/approvals"); len(list) != 0 {
		t.Fatalf("data lead must not see pay's queue: %v", list)
	}

	// Audit trail records submit and approve with actors.
	_, log := e.doList(t, devA, "/api/v1/requests/"+id+"/audit")
	if len(log) != 2 || log[0]["action"] != "submit" || log[1]["action"] != "approve" || log[1]["actor"] != payLead.user {
		t.Fatalf("audit = %v", log)
	}
}

func TestSecurityReviewNeedsSecOps(t *testing.T) {
	e := newServer(t)
	s := testutil.DevSpec()
	s.AdHocExceptions = []manifest.ExceptionReq{{RuleID: "xccdf_org.ssgproject.content_rule_x", Justification: "needs raw sockets for the packet capture lab"}}
	id := e.submit(t, devA, s)
	if code, _ := e.do(t, payLead, "POST", "/api/v1/requests/"+id+"/approval", map[string]any{"approved": true}); code != http.StatusForbidden {
		t.Fatalf("team lead on security review: %d", code)
	}
	if code, _ := e.do(t, secops, "POST", "/api/v1/requests/"+id+"/approval", map[string]any{"approved": true}); code != http.StatusAccepted {
		t.Fatalf("secops: %d", code)
	}
}

func (e env) doList(t *testing.T, w who, path string) (int, []map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+path, nil)
	req.Header.Set("X-Forge-Dev-User", w.user)
	req.Header.Set("X-Forge-Dev-Roles", w.roles)
	req.Header.Set("X-Forge-Dev-Teams", w.teams)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out []map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestCallbackTokenIsSingleUse(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, testutil.DevSpec())
	body := api.CallbackBody{
		ARFB64:      base64.StdEncoding.EncodeToString([]byte("<x/>")),
		BaselineB64: base64.StdEncoding.EncodeToString([]byte("{}")),
	}
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, body, "Authorization", "Bearer nope"); code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", code)
	}
	otherTok, _ := callbacktoken.Issue(key, "req-other", time.Hour, time.Now())
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, body, "Authorization", "Bearer "+otherTok); code != http.StatusUnauthorized {
		t.Fatalf("token for another request: %d", code)
	}
	tok, _ := callbacktoken.Issue(key, id, time.Hour, time.Now())
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, body, "Authorization", "Bearer "+tok); code != http.StatusAccepted {
		t.Fatalf("valid callback: %d", code)
	}
	// The same callback again is an idempotent retry; any other content is
	// refused, so the evidence the gates read cannot be swapped.
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, body, "Authorization", "Bearer "+tok); code != http.StatusAccepted {
		t.Fatalf("identical retry: %d", code)
	}
	forged := body
	forged.ARFB64 = base64.StdEncoding.EncodeToString([]byte("<forged-pass/>"))
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, forged, "Authorization", "Bearer "+tok); code != http.StatusConflict {
		t.Fatalf("callback with different evidence: %d", code)
	}
}

type fakeSigner struct{ principal string }

func (f *fakeSigner) Sign(_ context.Context, _, principal string, _ bool) (vaultssh.Cert, error) {
	f.principal = principal
	return vaultssh.Cert{Certificate: "ssh-ed25519-cert-v01@openssh.com AAAA", Principal: principal, ValidBefore: time.Now().Add(time.Hour)}, nil
}

func TestSSHCertOwnerOnlyAndReadyOnly(t *testing.T) {
	body := map[string]string{"publicKey": "ssh-ed25519 AAAA"}
	e := newServer(t)
	id := e.submit(t, devA, testutil.DevSpec())
	if code, _ := e.do(t, devA, "POST", "/api/v1/requests/"+id+"/ssh-cert", body); code != http.StatusNotImplemented {
		t.Fatalf("no signer configured: %d", code)
	}

	signer := &fakeSigner{}
	e = newServer(t, func(s *api.Server) { s.SSH = signer })
	id = e.submit(t, devA, testutil.DevSpec())
	path := "/api/v1/requests/" + id + "/ssh-cert"
	if code, _ := e.do(t, devA, "POST", path, body); code != http.StatusConflict {
		t.Fatalf("not ready yet: %d", code)
	}
	e.wf.set(id, workflow.StateReady)
	if code, _ := e.do(t, secops, "POST", path, body); code != http.StatusForbidden {
		t.Fatalf("non-owner (even secops) must not get a cert: %d", code)
	}
	code, res := e.do(t, devA, "POST", path, body)
	if code != http.StatusOK || res["principal"] != "a-van-der-merwe@"+id || signer.principal != "a-van-der-merwe@"+id {
		t.Fatalf("owner: %d %v (signer saw %q)", code, res, signer.principal)
	}
}

// Concurrent submissions must not all be auto-approved past the quota (3 VMs).
func TestConcurrentSubmitsRespectQuota(t *testing.T) {
	e := newServer(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := testutil.DevSpec()
			s.Hostname = fmt.Sprintf("dev-race-%02d", i)
			s.ComputeProfile = "standard"
			e.do(t, devA, "POST", "/api/v1/requests", s)
		}()
	}
	wg.Wait()
	e.wf.mu.Lock()
	defer e.wf.mu.Unlock()
	auto := 0
	for _, r := range e.wf.started {
		if r.Metadata.ApprovalTier == manifest.TierAutoApproved {
			auto++
		}
	}
	if auto != 3 || len(e.wf.started) != 8 {
		t.Fatalf("%d of %d submissions auto-approved; want exactly 3 (the rest need security review)", auto, len(e.wf.started))
	}
}

// A VM approved with ad-hoc CIS exceptions keeps them only for the approved
// lease: its owner cannot extend it, SecOps can.
func TestSecurityReviewLeaseNeedsSecOps(t *testing.T) {
	e := newServer(t)
	s := testutil.DevSpec()
	s.AdHocExceptions = []manifest.ExceptionReq{{RuleID: "xccdf_org.ssgproject.content_rule_x", Justification: "needs raw sockets for the packet capture lab"}}
	id := e.submit(t, devA, s)
	path := "/api/v1/requests/" + id + "/lease"
	if code, _ := e.do(t, devA, "POST", path, map[string]any{"days": 30}); code != http.StatusForbidden {
		t.Fatalf("owner extended a security-review VM: %d", code)
	}
	if code, _ := e.do(t, secops, "POST", path, map[string]any{"days": 30}); code == http.StatusForbidden {
		t.Fatalf("secops was refused: %d", code)
	}
}

// Dev mode trusts headers and a default user, so a web page the developer
// visits must not be able to drive the local API.
func TestDevModeRefusesCrossSite(t *testing.T) {
	e := newServer(t)
	spec := testutil.DevSpec()
	cases := []struct {
		name string
		hdr  []string
		want int
	}{
		{"cross-site fetch", []string{"Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
		{"foreign Origin", []string{"Origin", "https://evil.example"}, http.StatusForbidden},
		{"DNS rebinding Host", []string{"Host", "evil.example"}, http.StatusUnauthorized},
		{"text/plain form post", []string{"Content-Type", "text/plain", "X-Forge-Dev-User", devA.user}, http.StatusUnsupportedMediaType},
	}
	for _, c := range cases {
		b, _ := json.Marshal(spec)
		req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/requests/preview", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(c.hdr); i += 2 {
			if c.hdr[i] == "Host" {
				req.Host = c.hdr[i+1]
			} else {
				req.Header.Set(c.hdr[i], c.hdr[i+1])
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s: %d, want %d", c.name, resp.StatusCode, c.want)
		}
	}
	// Same-origin browser requests and plain API clients still work.
	if code, _ := e.do(t, devA, "POST", "/api/v1/requests/preview", spec, "Sec-Fetch-Site", "same-origin", "Origin", e.ts.URL); code != http.StatusOK {
		t.Errorf("same-origin request refused: %d", code)
	}
}

// A callback that hits our own outage must not burn the host's single-use
// token: the identical retry is accepted, a different one is not.
func TestCallbackRetryAfterOutage(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, testutil.DevSpec())
	body := api.CallbackBody{
		ARFB64:      base64.StdEncoding.EncodeToString([]byte("<x/>")),
		BaselineB64: base64.StdEncoding.EncodeToString([]byte("{}")),
	}
	tok, _ := callbacktoken.Issue(key, id, time.Hour, time.Now())
	e.wf.mu.Lock()
	e.wf.failSig = 1
	e.wf.mu.Unlock()
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, body, "Authorization", "Bearer "+tok); code != http.StatusInternalServerError {
		t.Fatalf("callback during outage: %d", code)
	}
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, body, "Authorization", "Bearer "+tok); code != http.StatusAccepted {
		t.Fatalf("retry after outage: %d", code)
	}
	other := body
	other.AnsibleRC = 1
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, other, "Authorization", "Bearer "+tok); code != http.StatusConflict {
		t.Fatalf("different callback after delivery: %d", code)
	}
}
