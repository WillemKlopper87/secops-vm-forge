package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/api"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

type logLine struct{ prio, msg string }

// scanHarness fakes oscap (writes an ARF with the given rule results) and
// captures syslog lines.
type scanHarness struct {
	t       *testing.T
	cfg     scanConfig
	results map[string]string // rule -> pass|fail|notapplicable
	rc      int
	args    []string
	logs    []logLine
	now     time.Time
}

func newScanHarness(t *testing.T, allowed []string, minEval int) *scanHarness {
	t.Helper()
	dir := t.TempDir()
	req := map[string]any{"resolution": map[string]any{
		"oscapProfile":      "xccdf_forge_profile_server",
		"oscapTailoring":    "/usr/share/forge/tailoring.xml",
		"ssgDatastream":     "/usr/share/forge/ssg-ds.xml",
		"minEvaluatedRules": minEval,
		"allowedFailRules":  allowed,
	}}
	b, _ := json.Marshal(req)
	reqPath := filepath.Join(dir, "request.json")
	if err := os.WriteFile(reqPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return &scanHarness{t: t, rc: 2, now: time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC), cfg: scanConfig{
		Request: reqPath, Dir: filepath.Join(dir, "compliance"), OSCAP: "oscap", MaxRuleLines: 50,
	}}
}

func (h *scanHarness) run() error {
	h.logs = nil
	fakeRun := func(name string, args ...string) (int, error) {
		h.args = append([]string{name}, args...)
		arf := args[slices.Index(args, "--results-arf")+1]
		var sb strings.Builder
		sb.WriteString("<arf>")
		for _, id := range slices.Sorted(maps.Keys(h.results)) {
			fmt.Fprintf(&sb, `<rule-result idref="%s"><result>%s</result></rule-result>`, id, h.results[id])
		}
		sb.WriteString("</arf>")
		if err := os.WriteFile(arf, []byte(sb.String()), 0o600); err != nil {
			return -1, err
		}
		return h.rc, nil
	}
	log := func(prio, msg string) error {
		h.logs = append(h.logs, logLine{prio, msg})
		return nil
	}
	return runScan(h.cfg, fakeRun, log, func() time.Time { return h.now })
}

func runScanAt(h *scanHarness, at time.Time) error {
	h.now = at
	return h.run()
}

func (h *scanHarness) last() scanState {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.cfg.Dir, "last.json"))
	if err != nil {
		h.t.Fatal(err)
	}
	var s scanState
	if err := json.Unmarshal(b, &s); err != nil {
		h.t.Fatal(err)
	}
	return s
}

func TestScanPassWhenFailuresAreExcepted(t *testing.T) {
	h := newScanHarness(t, []string{"rule_excepted"}, 0)
	h.results = map[string]string{"rule_a": "pass", "rule_b": "pass", "rule_excepted": "fail", "rule_na": "notapplicable"}
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	want := []string{"oscap", "xccdf", "eval", "--profile", "xccdf_forge_profile_server",
		"--tailoring-file", "/usr/share/forge/tailoring.xml", "--results-arf"}
	if !slices.Equal(h.args[:len(want)], want) || h.args[len(h.args)-1] != "/usr/share/forge/ssg-ds.xml" {
		t.Errorf("oscap args = %v", h.args)
	}
	if len(h.logs) != 1 || h.logs[0].prio != "notice" ||
		!strings.HasPrefix(h.logs[0].msg, "result=pass percent=100.0 passed=2 failed=0 excepted=1 evaluated=") {
		t.Fatalf("logs = %+v", h.logs)
	}
	if s := h.last(); s.Result != "pass" || !s.Score.Pass {
		t.Errorf("last.json = %+v", s)
	}
	if _, err := os.Stat(filepath.Join(h.cfg.Dir, "arf.xml")); err != nil {
		t.Errorf("ARF not kept: %v", err)
	}
}

func TestScanDriftReportsNewAndStillFailing(t *testing.T) {
	h := newScanHarness(t, nil, 0)
	h.results = map[string]string{"rule_a": "fail", "rule_b": "pass", "rule_c": "pass"}
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	// Next week: rule_a still fails, rule_c drifted.
	h.results["rule_c"] = "fail"
	if err := h.run(); err != nil {
		t.Fatalf("drift must not fail the command: %v", err)
	}
	if h.logs[0].prio != "warning" || !strings.Contains(h.logs[0].msg, "result=drift") ||
		!strings.Contains(h.logs[0].msg, "failed=2 ") || !strings.Contains(h.logs[0].msg, "new_failures=1 fixed=0") ||
		!strings.Contains(h.logs[0].msg, `reason="2 rule(s) failed outside the Exceptions Register"`) {
		t.Errorf("summary = %+v", h.logs[0])
	}
	got := []string{h.logs[1].msg, h.logs[2].msg}
	want := []string{"result=drift rule=rule_a state=still_failing", "result=drift rule=rule_c state=new"}
	if !slices.Equal(got, want) {
		t.Errorf("rule lines = %q, want %q", got, want)
	}
	if s := h.last(); s.Result != "drift" || len(s.Score.Failed) != 2 {
		t.Errorf("last.json = %+v", s)
	}

	// Fixed: rule_a passes again.
	h.results["rule_a"] = "pass"
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.logs[0].msg, "new_failures=0 fixed=1") {
		t.Errorf("summary after fix = %q", h.logs[0].msg)
	}
}

func TestScanTruncatesRuleLines(t *testing.T) {
	h := newScanHarness(t, nil, 0)
	h.cfg.MaxRuleLines = 2
	h.results = map[string]string{"r1": "fail", "r2": "fail", "r3": "fail", "r4": "fail"}
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	if len(h.logs) != 4 || h.logs[3].msg != "result=drift rule_lines_truncated=2" {
		t.Errorf("logs = %+v", h.logs)
	}
}

func TestScanContentMismatchIsDrift(t *testing.T) {
	h := newScanHarness(t, nil, 150)
	h.results = map[string]string{"r1": "pass", "r2": "notapplicable"}
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	if h.logs[0].prio != "warning" || !strings.Contains(h.logs[0].msg, "datastream may not match") {
		t.Errorf("summary = %+v", h.logs[0])
	}
}

func TestScanOSCAPErrorIsReported(t *testing.T) {
	h := newScanHarness(t, nil, 0)
	h.rc = 1
	if err := h.run(); err == nil {
		t.Fatal("want error for oscap exit 1")
	}
	if len(h.logs) != 1 || h.logs[0].prio != "err" || !strings.HasPrefix(h.logs[0].msg, "result=error") {
		t.Errorf("logs = %+v", h.logs)
	}
	if _, err := os.Stat(filepath.Join(h.cfg.Dir, "last.json")); err == nil {
		t.Error("a failed scan must not overwrite last.json")
	}
}

func TestScanSkipsUnprovisionedHost(t *testing.T) {
	h := newScanHarness(t, nil, 0)
	h.cfg.Request = filepath.Join(t.TempDir(), "missing.json")
	if err := h.run(); err != nil || len(h.logs) != 0 {
		t.Errorf("err=%v logs=%+v", err, h.logs)
	}
}

// The scan reports to the real forge-api handler with the VM's secret:
// shapes match and the portal store holds the result.
func TestScanReportsToForgeAPI(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 32)
	mem := store.NewMemory()
	if err := mem.Create(context.Background(), store.Record{RequestID: "req-1", Owner: "a@x", Hostname: "dev-1",
		Role: "developer", Tier: "auto-approved", VCPU: 2, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	srv := &api.Server{Store: mem, CallbackKey: key, Auth: api.DevAuth{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	h := newScanHarness(t, nil, 0)
	h.cfg.Report = filepath.Join(t.TempDir(), "report.json")
	h.cfg.HTTP = ts.Client()
	// As the callback does: register the key hash, then save the URL.
	kh, err := reportKeyHash(h.cfg.Report)
	if err != nil {
		t.Fatal(err)
	}
	if err := mem.SetReportKey(context.Background(), "req-1", kh); err != nil {
		t.Fatal(err)
	}
	if err := saveReportURL(ts.URL+"/api/v1/callback/req-1", reportGrant{Path: "/api/v1/compliance/req-1"}, h.cfg.Report); err != nil {
		t.Fatal(err)
	}
	h.results = map[string]string{"rule_a": "fail", "rule_b": "pass"}
	// The harness clock is fixed; the API checks scannedAt against now.
	if err := runScanAt(h, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, l := range h.logs {
		if strings.Contains(l.msg, "report=failed") {
			t.Fatalf("report failed: %s", l.msg)
		}
	}
	got, _ := mem.Compliance(context.Background(), []string{"req-1"})
	if c := got["req-1"]; c.Result != "drift" || len(c.Failed) != 1 || c.Failed[0] != "rule_a" {
		t.Fatalf("stored = %+v", got)
	}
	// The secret is stable across calls (callback retries stay identical)
	// and the file is root-only.
	if again, _ := reportKeyHash(h.cfg.Report); again != kh {
		t.Error("report secret changed between calls")
	}
	if st, _ := os.Stat(h.cfg.Report); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("report file mode = %v", st.Mode().Perm())
	}

	// Decommissioned: the scan still succeeds, the failure is logged.
	_ = mem.Deactivate(context.Background(), "req-1", "destroyed")
	if err := runScanAt(h, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if last := h.logs[len(h.logs)-1]; !strings.Contains(last.msg, "report=failed") || last.prio != "warning" {
		t.Errorf("last log = %+v", last)
	}
}

func TestSaveReportURLStaysOnOrigin(t *testing.T) {
	p := filepath.Join(t.TempDir(), "report.json")
	if _, err := reportKeyHash(p); err != nil {
		t.Fatal(err)
	}
	for _, g := range []reportGrant{
		{Path: "//evil.example/api/v1/compliance/x"},
		{Path: "/api/v1/other"},
	} {
		if err := saveReportURL("https://forge.internal/api/v1/callback/x", g, p); err == nil {
			t.Errorf("accepted %+v", g)
		}
	}
	// Without a saved URL the scan does not report.
	if err := postReport(http.DefaultClient, p, complianceReport{}, 0); !errors.Is(err, errNoReportGrant) {
		t.Errorf("post without URL: %v", err)
	}
}

// forge-agent callback sends the report key hash (stable across runs, so a
// retry is byte-identical) and records the report URL from the response.
func TestCallbackRegistersReportKey(t *testing.T) {
	var hashes []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		h, _ := body["reportKeySha256"].(string)
		hashes = append(hashes, h)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		w.Write([]byte(`{"report":{"path":"/api/v1/compliance/req-1"}}`))
	}))
	defer ts.Close()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	report := filepath.Join(dir, "report.json")
	for range 2 {
		args := []string{"--url", ts.URL + "/api/v1/callback/req-1", "--token-file", write("token", "tok"),
			"--arf", write("arf.xml", "<x/>"), "--baseline", write("baseline.json", "{}"),
			"--ansible-rc", write("rc", "0"), "--report", report}
		if err := cmdCallback(args); err != nil {
			t.Fatal(err)
		}
	}
	if len(hashes) != 2 || len(hashes[0]) != 64 || hashes[0] != hashes[1] {
		t.Fatalf("report key hashes = %q", hashes)
	}
	rf, err := readReportFile(report)
	if err != nil || rf.URL != ts.URL+"/api/v1/compliance/req-1" || rf.Secret == "" {
		t.Fatalf("report file = %+v %v", rf, err)
	}
	if strings.Contains(strings.Join(hashes, ""), rf.Secret) {
		t.Fatal("the secret itself must never be sent in the callback")
	}
}

func TestRebootRequired(t *testing.T) {
	dir := t.TempDir()
	flag, debian := filepath.Join(dir, "reboot-required"), filepath.Join(dir, "debian_version")
	touch := func(p string) {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rc := func(code int, err error) runFunc {
		return func(name string, args ...string) (int, error) {
			if name != "needs-restarting" || !slices.Equal(args, []string{"-r"}) {
				t.Errorf("ran %s %v", name, args)
			}
			return code, err
		}
	}
	show := func(b *bool) string {
		if b == nil {
			return "unknown"
		}
		return fmt.Sprint(*b)
	}
	deb := scanConfig{RebootFlag: flag, DebianMarker: debian}
	el := scanConfig{RebootFlag: flag, DebianMarker: debian, NeedsRestarting: "needs-restarting"}

	for name, tc := range map[string]struct {
		cfg   scanConfig
		files []string
		run   runFunc
		want  string
	}{
		"debian, flag file present": {deb, []string{debian, flag}, nil, "true"},
		"debian, no flag file":      {deb, []string{debian}, nil, "false"},
		"el, reboot needed":         {el, nil, rc(1, nil), "true"},
		"el, no reboot needed":      {el, nil, rc(0, nil), "false"},
		"el, tool missing":          {el, nil, rc(-1, errors.New("not found")), "unknown"},
		"el, tool fails":            {el, nil, rc(3, nil), "unknown"},
		"neither family":            {scanConfig{}, nil, nil, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			os.Remove(flag)
			os.Remove(debian)
			for _, f := range tc.files {
				touch(f)
			}
			if got := show(rebootRequired(tc.cfg, tc.run)); got != tc.want {
				t.Errorf("rebootRequired = %s, want %s", got, tc.want)
			}
		})
	}
}
