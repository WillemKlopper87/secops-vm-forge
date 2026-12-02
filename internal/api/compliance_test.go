package api_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/api"
	"github.com/WillemKlopper87/secops-vm-forge/internal/callbacktoken"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
)

func report(result string, failed ...string) api.ComplianceReport {
	r := api.ComplianceReport{ScannedAt: time.Now().UTC().Add(-time.Minute), Result: result,
		Percent: 98, Passed: 196, Evaluated: 200, NotApplicable: 40, Excepted: 2, Failed: failed}
	if result == "drift" {
		r.Reason = "rule(s) failed outside the Exceptions Register"
	}
	return r
}

// The callback hands over the report credential; reports renew it; the
// portal API serves the latest result to those who can see the request.
func TestComplianceReportFlow(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, testutil.DevSpec())
	cbTok, _ := callbacktoken.Issue(key, id, time.Hour, time.Now())
	code, out := e.do(t, anon, "POST", "/api/v1/callback/"+id, api.CallbackBody{
		ARFB64: base64.StdEncoding.EncodeToString([]byte("<x/>")), BaselineB64: base64.StdEncoding.EncodeToString([]byte("{}")),
	}, "Authorization", "Bearer "+cbTok)
	if code != http.StatusAccepted {
		t.Fatalf("callback: %d", code)
	}
	grant, _ := out["report"].(map[string]any)
	path, _ := grant["path"].(string)
	tok, _ := grant["token"].(string)
	if path != "/api/v1/compliance/"+id || tok == "" {
		t.Fatalf("callback report grant = %v", out)
	}

	// The callback token is not a report token, and vice versa.
	if code, _ := e.do(t, anon, "POST", path, report("pass"), "Authorization", "Bearer "+cbTok); code != http.StatusUnauthorized {
		t.Fatalf("callback token used for a report: %d", code)
	}
	if code, _ := e.do(t, devA, "GET", "/api/v1/requests/"+id+"/compliance", nil); code != http.StatusNotFound {
		t.Fatalf("before any report: %d", code)
	}

	first := report("pass")
	code, out = e.do(t, anon, "POST", path, first, "Authorization", "Bearer "+tok)
	if code != http.StatusOK || out["token"] == "" || out["path"] != path {
		t.Fatalf("pass report: %d %v", code, out)
	}
	next := out["token"].(string)

	drift := report("drift", "rule_b", "rule_a", "rule_a")
	drift.ScannedAt = first.ScannedAt.Add(30 * time.Second)
	if code, out := e.do(t, anon, "POST", path, drift, "Authorization", "Bearer "+next); code != http.StatusOK {
		t.Fatalf("drift report: %d %v", code, out)
	}
	// Replaying the older pass is refused.
	if code, _ := e.do(t, anon, "POST", path, first, "Authorization", "Bearer "+next); code != http.StatusConflict {
		t.Fatalf("replayed older report: %d", code)
	}

	code, out = e.do(t, devA, "GET", "/api/v1/requests/"+id+"/compliance", nil)
	if code != http.StatusOK || out["result"] != "drift" || out["driftSince"] == nil {
		t.Fatalf("owner view: %d %v", code, out)
	}
	if f, _ := out["failed"].([]any); len(f) != 2 || f[0] != "rule_a" {
		t.Errorf("failed rules sorted and deduplicated: %v", out["failed"])
	}
	if code, _ := e.do(t, devB, "GET", "/api/v1/requests/"+id+"/compliance", nil); code != http.StatusNotFound {
		t.Fatalf("another team's VM visible: %d", code)
	}

	// Only result changes are audited (here: drift).
	log, _ := e.store.AuditLog(context.Background(), id)
	var actions []string
	for _, ev := range log {
		if strings.HasPrefix(ev.Action, "compliance-") {
			actions = append(actions, ev.Action+" by "+ev.Actor)
		}
	}
	if len(actions) != 1 || !strings.HasPrefix(actions[0], "compliance-drift by host:") {
		t.Errorf("audit = %v", actions)
	}

	// A decommissioned VM's reports are refused.
	if err := e.store.Deactivate(context.Background(), id, "destroyed"); err != nil {
		t.Fatal(err)
	}
	late := report("pass")
	late.ScannedAt = drift.ScannedAt.Add(time.Second)
	if code, _ := e.do(t, anon, "POST", path, late, "Authorization", "Bearer "+next); code != http.StatusGone {
		t.Fatalf("report after decommission: %d", code)
	}
}

func TestComplianceReportValidation(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, testutil.DevSpec())
	tok, _ := callbacktoken.IssueReport(key, id, time.Hour, time.Now())
	other, _ := callbacktoken.IssueReport(key, "req-other", time.Hour, time.Now())
	if code, _ := e.do(t, anon, "POST", "/api/v1/compliance/"+id, report("pass"), "Authorization", "Bearer "+other); code != http.StatusUnauthorized {
		t.Fatalf("token for another request: %d", code)
	}
	for name, mut := range map[string]func(*api.ComplianceReport){
		"unknown result":       func(r *api.ComplianceReport) { r.Result = "ok" },
		"pass with failures":   func(r *api.ComplianceReport) { r.Failed = []string{"rule_a"} },
		"drift without detail": func(r *api.ComplianceReport) { r.Result = "drift" },
		"future scan":          func(r *api.ComplianceReport) { r.ScannedAt = time.Now().Add(time.Hour) },
		"old scan":             func(r *api.ComplianceReport) { r.ScannedAt = time.Now().Add(-40 * 24 * time.Hour) },
		"bad percent":          func(r *api.ComplianceReport) { r.Percent = 101 },
		"bad rule id": func(r *api.ComplianceReport) {
			r.Result, r.Failed = "drift", []string{"rule a<script>"}
		},
		"control chars in reason": func(r *api.ComplianceReport) { r.Result, r.Reason = "drift", "x\x1b[31m" },
	} {
		t.Run(name, func(t *testing.T) {
			r := report("pass")
			mut(&r)
			if code, _ := e.do(t, anon, "POST", "/api/v1/compliance/"+id, r, "Authorization", "Bearer "+tok); code != http.StatusBadRequest {
				t.Errorf("got %d, want 400", code)
			}
		})
	}
}
