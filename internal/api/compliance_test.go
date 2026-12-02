package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

func keyHash(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// The callback registers the hash of the VM's own secret; reports carry the
// secret; the portal API serves the latest result to those who can see it.
func TestComplianceReportFlow(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, testutil.DevSpec())
	const secret = "vm-generated-secret-0123456789abcdef0123456789"
	cbTok, _ := callbacktoken.Issue(key, id, time.Hour, time.Now())
	cb := api.CallbackBody{
		ARFB64: base64.StdEncoding.EncodeToString([]byte("<x/>")), BaselineB64: base64.StdEncoding.EncodeToString([]byte("{}")),
		ReportKeySHA: keyHash(secret),
	}
	path := "/api/v1/compliance/" + id
	// Before the callback no key is registered: nothing authenticates.
	if code, _ := e.do(t, anon, "POST", path, report("pass"), "Authorization", "Bearer "+secret); code != http.StatusUnauthorized {
		t.Fatalf("report before registration: %d", code)
	}
	code, out := e.do(t, anon, "POST", "/api/v1/callback/"+id, cb, "Authorization", "Bearer "+cbTok)
	grant, _ := out["report"].(map[string]any)
	if code != http.StatusAccepted || grant["path"] != path || grant["token"] != nil {
		t.Fatalf("callback: %d %v", code, out)
	}
	// Replaying the callback (its token is readable from user-data) with
	// the attacker's own key is refused: the digest binds the key.
	evil := cb
	evil.ReportKeySHA = keyHash("attacker")
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, evil, "Authorization", "Bearer "+cbTok); code != http.StatusConflict {
		t.Fatalf("callback replay with another key: %d", code)
	}
	for _, bad := range []string{"attacker", cbTok, ""} {
		if code, _ := e.do(t, anon, "POST", path, report("pass"), "Authorization", "Bearer "+bad); code != http.StatusUnauthorized {
			t.Fatalf("report with %q: %d", bad, code)
		}
	}
	if code, _ := e.do(t, devA, "GET", "/api/v1/requests/"+id+"/compliance", nil); code != http.StatusNotFound {
		t.Fatalf("before any report: %d", code)
	}

	first := report("pass")
	if code, out := e.do(t, anon, "POST", path, first, "Authorization", "Bearer "+secret); code != http.StatusNoContent {
		t.Fatalf("pass report: %d %v", code, out)
	}
	drift := report("drift", "rule_b", "rule_a", "rule_a")
	drift.ScannedAt = first.ScannedAt.Add(30 * time.Second)
	if code, out := e.do(t, anon, "POST", path, drift, "Authorization", "Bearer "+secret); code != http.StatusNoContent {
		t.Fatalf("drift report: %d %v", code, out)
	}
	// Replaying the older pass is refused.
	if code, _ := e.do(t, anon, "POST", path, first, "Authorization", "Bearer "+secret); code != http.StatusConflict {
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
	if code, _ := e.do(t, anon, "POST", path, late, "Authorization", "Bearer "+secret); code != http.StatusGone {
		t.Fatalf("report after decommission: %d", code)
	}
}

// Agents without report support call back as before and get no grant.
func TestCallbackWithoutReportKey(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, testutil.DevSpec())
	tok, _ := callbacktoken.Issue(key, id, time.Hour, time.Now())
	cb := api.CallbackBody{ARFB64: base64.StdEncoding.EncodeToString([]byte("<x/>")), BaselineB64: base64.StdEncoding.EncodeToString([]byte("{}"))}
	code, out := e.do(t, anon, "POST", "/api/v1/callback/"+id, cb, "Authorization", "Bearer "+tok)
	if code != http.StatusAccepted || out["report"] != nil {
		t.Fatalf("callback without key: %d %v", code, out)
	}
	cb.ReportKeySHA = "NOT-HEX"
	if code, _ := e.do(t, anon, "POST", "/api/v1/callback/"+id, cb, "Authorization", "Bearer "+tok); code != http.StatusBadRequest {
		t.Fatalf("malformed key hash: %d", code)
	}
}

func TestComplianceReportValidation(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, testutil.DevSpec())
	const tok = "secret-of-this-vm"
	if err := e.store.SetReportKey(context.Background(), id, keyHash(tok)); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.do(t, anon, "POST", "/api/v1/compliance/req-other", report("pass"), "Authorization", "Bearer "+tok); code != http.StatusUnauthorized {
		t.Fatalf("secret used for another request: %d", code)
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
