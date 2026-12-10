package api_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/api"
	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

func (e env) page(t *testing.T, w who, method, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("X-Forge-Dev-User", w.user)
	req.Header.Set("X-Forge-Dev-Roles", w.roles)
	req.Header.Set("X-Forge-Dev-Teams", w.teams)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 10 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func devForm(hostname string) url.Values {
	return url.Values{
		"hostname": {hostname}, "distro": {"ubuntu-24.04"}, "target": {"aws-eu-west-1"},
		"computeProfile": {"engineering"}, "leaseDays": {"180"}, "role": {"developer"},
		"module": {"docker-ce", "python-312"},
	}
}

func TestNewRequestPage(t *testing.T) {
	e := newServer(t)
	resp, body := e.page(t, devA, "GET", "/requests/new", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP = %q", csp)
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "style=") || strings.Contains(body, " onclick=") {
		t.Fatal("page contains inline script/style, which the CSP would block")
	}
	for _, want := range []string{"Ubuntu 24.04 LTS", "Rocky Linux 9", "Docker Engine &#43; Compose", `value="workstation"`, "Azure South Africa North", "On-premises vSphere"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	// The workstation radio input must not carry the disabled attribute.
	if i := strings.Index(body, `value="workstation"`); i < 0 {
		t.Error("workstation role missing")
	} else if end := strings.Index(body[i:], ">"); strings.Contains(body[i:i+end], "disabled") {
		t.Error("workstation role should be selectable")
	}
	if r, _ := e.page(t, anon, "GET", "/static/forge.js", nil); r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Cache-Control"), "public") {
		t.Fatalf("static asset: %d %q", r.StatusCode, r.Header.Get("Cache-Control"))
	}
}

func TestSubmitFormEscapesAndRedirects(t *testing.T) {
	e := newServer(t)
	resp, body := e.page(t, devA, "POST", "/requests", devForm(`bad"><script>alert(1)</script>`))
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid hostname: %d", resp.StatusCode)
	}
	if strings.Contains(body, "<script>alert(1)") {
		t.Fatal("user input rendered unescaped")
	}
	if !strings.Contains(body, "must be 3-63 chars") {
		t.Fatal("validation error not shown next to the field")
	}

	resp, _ = e.page(t, devA, "POST", "/requests", devForm("dev-portal-01"))
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/requests/req-") {
		t.Fatalf("submit: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestDetailActionsAndAudit(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, serverSpec())
	path := "/requests/" + id

	_, owner := e.page(t, devA, "GET", path, nil)
	_, lead := e.page(t, payLead, "GET", path, nil)
	if strings.Contains(owner, `value="approve"`) || !strings.Contains(lead, `value="approve"`) {
		t.Fatal("approve button must show for the team lead and not for the owner")
	}
	if r, _ := e.page(t, dataLead, "GET", path, nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("other team's lead: %d", r.StatusCode)
	}

	xss := `<img src=x onerror=alert(1)>`
	resp, _ := e.page(t, payLead, "POST", path+"/decision", url.Values{"decision": {"reject"}, "reason": {xss}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reject: %d", resp.StatusCode)
	}
	_, body := e.page(t, devA, "GET", path, nil)
	if strings.Contains(body, xss) || !strings.Contains(body, "reject") {
		t.Fatal("audit trail must show the rejection, escaped")
	}
}

func TestEventsStreamEndsWhenDone(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, serverSpec())
	e.wf.set(id, workflow.StateReady)
	resp, body := e.page(t, devA, "GET", "/requests/"+id+"/events", nil)
	if resp.Header.Get("Content-Type") != "text/event-stream" || !strings.Contains(body, `data: {"status"`) || !strings.Contains(body, "event: done") {
		t.Fatalf("SSE: %s\n%s", resp.Header.Get("Content-Type"), body)
	}
	if r, _ := e.page(t, devB, "GET", "/requests/"+id+"/events", nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("other user's stream: %d", r.StatusCode)
	}
}

func TestFleetScopedToCaller(t *testing.T) {
	e := newServer(t)
	e.submit(t, devA, devSpecHost("dev-a-01"))
	e.submit(t, devB, devSpecHost("dev-b-01"))
	_, a := e.page(t, devA, "GET", "/fleet", nil)
	_, s := e.page(t, secops, "GET", "/fleet", nil)
	if !strings.Contains(a, "dev-a-01") || strings.Contains(a, "dev-b-01") {
		t.Fatal("developer fleet view must only show their own VMs")
	}
	if !strings.Contains(s, "dev-a-01") || !strings.Contains(s, "dev-b-01") {
		t.Fatal("secops fleet view must show everything")
	}
}

func devSpecHost(h string) manifest.Spec {
	s := testutil.DevSpec()
	s.Hostname = h
	return s
}

func TestFleetShowsHealth(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, devSpecHost("dev-health-01"))
	ctx := context.Background()
	e.store.MarkReady(ctx, id, time.Now())
	e.store.RecordHealth(ctx, store.HostHealth{RequestID: id, CheckedAt: time.Now(), Healthy: false, Reason: "no SIEM events for 30m0s"})
	_, body := e.page(t, devA, "GET", "/fleet", nil)
	if !strings.Contains(body, "unhealthy") || !strings.Contains(body, "no SIEM events for 30m0s") {
		t.Fatal("fleet page must show unhealthy hosts with the reason")
	}
}

func TestFleetAndDetailShowWeeklyScan(t *testing.T) {
	e := newServer(t)
	id := e.submit(t, devA, devSpecHost("dev-scan-01"))
	ctx := context.Background()
	if _, err := e.store.RecordCompliance(ctx, store.HostCompliance{RequestID: id, ScannedAt: time.Now().Add(-10 * 24 * time.Hour),
		ReceivedAt: time.Now(), Result: "drift", Percent: 97.5, Passed: 39, Evaluated: 40,
		Failed: []string{"xccdf_org.ssgproject.content_rule_<b>x</b>"}, Reason: "1 rule(s) failed outside the Exceptions Register"}); err != nil {
		t.Fatal(err)
	}
	_, fleet := e.page(t, devA, "GET", "/fleet", nil)
	if !strings.Contains(fleet, ">drift<") || !strings.Contains(fleet, "1 rule(s)") || !strings.Contains(fleet, ">stale<") {
		t.Fatal("fleet page must show drift, the failing count and a stale scan")
	}
	_, detail := e.page(t, devA, "GET", "/requests/"+id, nil)
	if !strings.Contains(detail, "Weekly compliance scan") || !strings.Contains(detail, "content_rule_&lt;b&gt;x&lt;/b&gt;") {
		t.Fatal("detail page must list failing rules, escaped")
	}
}

func TestBaselinePage(t *testing.T) {
	e := newServer(t)
	resp, body := e.page(t, devA, "GET", "/baseline?distro=rocky-9&role=developer", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "style=") {
		t.Fatal("inline script/style would be blocked by the CSP")
	}
	for _, want := range []string{
		"Hardening baseline", "Rocky Linux 9", `aria-current="page">Developer`,
		"EXC-IMG-001", "ADD-IMG-001", "EXC-DEV-002", "relaxed on Developer",
		"getenforce", "xccdf_org.ssgproject.content_profile_cis_server_l1", "NO-SSHCBC",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	// Ubuntu shows its own tools and no RHEL-only controls.
	_, body = e.page(t, devA, "GET", "/baseline?distro=ubuntu-24.04", nil)
	if !strings.Contains(body, "ufw") || strings.Contains(body, "update-crypto-policies --show") {
		t.Error("ubuntu page shows the wrong distro details")
	}
	// Unknown values fall back to defaults instead of failing.
	if r, _ := e.page(t, devA, "GET", "/baseline?distro=nope&role=../x", nil); r.StatusCode != http.StatusOK {
		t.Errorf("fallback status %d", r.StatusCode)
	}
	if r, _ := e.page(t, anon, "GET", "/baseline", nil); r.StatusCode == http.StatusOK {
		t.Error("baseline page served to an anonymous user")
	}
}

// swapRegistry lets a test register a newer image after a VM was built.
type swapRegistry struct{ r *imagereg.Static }

func (s *swapRegistry) Latest(ctx context.Context, distro, target string) (imagereg.Image, error) {
	return s.r.Latest(ctx, distro, target)
}
func (s *swapRegistry) ByRefs(ctx context.Context, refs []string) (map[string]imagereg.Image, error) {
	return s.r.ByRefs(ctx, refs)
}

func TestFleetShowsImageAgeAndReboot(t *testing.T) {
	parse := func(yaml string) *imagereg.Static {
		r, err := imagereg.ParseStatic([]byte(yaml))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	const old = `images:
  - {distro: ubuntu-24.04, target: aws-eu-west-1, ref: ami-old, version: "2026.11.1", builtAt: 2026-11-03T02:00:00Z, oscapScore: 99}
`
	reg := &swapRegistry{parse(old)}
	now := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC) // 117 days after the build
	e := newServer(t, func(s *api.Server) { s.Images, s.Now = reg, func() time.Time { return now } })
	id := e.submit(t, devA, devSpecHost("dev-image-01"))

	_, fleet := e.page(t, devA, "GET", "/fleet", nil)
	if !strings.Contains(fleet, "2026.11.1") || !strings.Contains(fleet, "117 days old") || !strings.Contains(fleet, ">old<") {
		t.Fatal("fleet page must show the image version, its age and that it is old")
	}
	if strings.Contains(fleet, "newer:") {
		t.Fatal("no newer image is registered yet")
	}

	reg.r = parse(old + `  - {distro: ubuntu-24.04, target: aws-eu-west-1, ref: ami-new, version: "2027.02.1", builtAt: 2027-02-02T02:00:00Z, oscapScore: 99}
`)
	ctx := context.Background()
	yes := true
	if _, err := e.store.RecordCompliance(ctx, store.HostCompliance{RequestID: id, ScannedAt: now.Add(-time.Hour),
		ReceivedAt: now, Result: "pass", Percent: 100, RebootRequired: &yes}); err != nil {
		t.Fatal(err)
	}
	_, fleet = e.page(t, devA, "GET", "/fleet", nil)
	if !strings.Contains(fleet, "newer: <span class=\"mono\">2027.02.1</span>") {
		t.Fatal("fleet page must name the newer image")
	}
	if !strings.Contains(fleet, "reboot needed") {
		t.Fatal("fleet page must show that a reboot is needed")
	}
}
