package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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
	return &scanHarness{t: t, rc: 2, cfg: scanConfig{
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
	now := func() time.Time { return time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC) }
	return runScan(h.cfg, fakeRun, log, now)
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
