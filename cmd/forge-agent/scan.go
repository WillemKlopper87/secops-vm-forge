package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/oscap"
)

// ---- scan --------------------------------------------------------------------

// cmdScan is the weekly compliance check on a running VM (systemd timer
// forge-compliance-scan). It runs OpenSCAP with the same profile, tailoring
// and datastream the VM was provisioned with, scores the results against the
// role's allowed failures from the Exceptions Register, and reports to syslog
// local5, which the SIEM forwarder ships:
//
//	result=pass  (notice)   every failure is covered by an exception
//	result=drift (warning)  a rule fails outside the register; one line per rule
//	result=error (err)      the scan itself failed
//
// Drift is reported, not treated as a command failure.
func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	req := fs.String("request", "/etc/forge/request.json", "resolved request")
	dir := fs.String("dir", "/var/lib/forge/compliance", "results directory (ARF + last result)")
	bin := fs.String("oscap", "oscap", "oscap binary")
	maxRules := fs.Int("max-rule-lines", 50, "at most this many per-rule drift lines")
	report := fs.String("report", "/etc/forge/report.json", "report secret and URL (from the callback)")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError
	return runScan(scanConfig{Request: *req, Dir: *dir, OSCAP: *bin, MaxRuleLines: *maxRules,
		Report: *report, HTTP: &http.Client{Timeout: time.Minute}, RetryDelay: 30 * time.Second,
		RebootFlag: "/var/run/reboot-required", DebianMarker: "/etc/debian_version",
		NeedsRestarting: "needs-restarting"},
		execRun, sysLog, time.Now)
}

type scanConfig struct {
	Request      string
	Dir          string
	OSCAP        string
	MaxRuleLines int
	Report       string       // report secret + URL file; reporting is skipped without a URL
	HTTP         *http.Client // for the report to forge-api
	RetryDelay   time.Duration
	// RebootFlag is the file Debian-family systems create when an update
	// needs a reboot; NeedsRestarting is the RHEL-family check (dnf-utils).
	RebootFlag      string
	DebianMarker    string // present on Debian-family hosts
	NeedsRestarting string
}

// scanRequest is the part of /etc/forge/request.json the scan reads.
type scanRequest struct {
	Resolution struct {
		OSCAPProfile     string   `json:"oscapProfile"`
		OSCAPTailoring   string   `json:"oscapTailoring"`
		SSGDatastream    string   `json:"ssgDatastream"`
		MinEvaluated     int      `json:"minEvaluatedRules"`
		AllowedFailRules []string `json:"allowedFailRules"`
	} `json:"resolution"`
}

// scanState is kept between runs to report what changed.
type scanState struct {
	At     time.Time   `json:"at"`
	Result string      `json:"result"`
	Score  oscap.Score `json:"score"`
}

type runFunc func(name string, args ...string) (int, error)
type logFunc func(priority, msg string) error

func runScan(c scanConfig, run runFunc, log logFunc, now func() time.Time) error {
	b, err := os.ReadFile(c.Request)
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Println("forge-agent scan: host not provisioned yet; nothing to scan")
		return nil
	}
	if err != nil {
		return err
	}
	var r scanRequest
	if err := json.Unmarshal(b, &r); err != nil {
		return fmt.Errorf("scan: %s: %w", c.Request, err)
	}
	res := r.Resolution
	if res.OSCAPProfile == "" || res.OSCAPTailoring == "" || res.SSGDatastream == "" {
		return reportError(log, "request has no OpenSCAP profile, tailoring or datastream")
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}

	tmp := filepath.Join(c.Dir, "arf.xml.tmp")
	_ = os.Remove(tmp)
	// oscap exit codes: 0 all pass, 2 some rules failed, anything else = error.
	rc, err := run(c.OSCAP, "xccdf", "eval",
		"--profile", res.OSCAPProfile,
		"--tailoring-file", res.OSCAPTailoring,
		"--results-arf", tmp,
		res.SSGDatastream)
	if err != nil || (rc != 0 && rc != 2) {
		return reportError(log, fmt.Sprintf("oscap exit=%d err=%v", rc, err))
	}
	f, err := os.Open(tmp) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return reportError(log, "no ARF written: "+err.Error())
	}
	s, err := oscap.Evaluate(f, res.AllowedFailRules)
	f.Close() // #nosec G104 -- best-effort close of read-only handle
	if err != nil {
		return reportError(log, err.Error())
	}
	if res.MinEvaluated > 0 {
		s.RequireEvaluated(res.MinEvaluated)
	}
	// The ARF describes the host in detail: root only, like the directory.
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(c.Dir, "arf.xml")); err != nil {
		return err
	}

	var prev scanState
	statePath := filepath.Join(c.Dir, "last.json")
	if pb, err := os.ReadFile(statePath); err == nil { // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
		_ = json.Unmarshal(pb, &prev)
	}
	newFails := minus(s.Failed, prev.Score.Failed)
	fixed := minus(prev.Score.Failed, s.Failed)

	result, prio := "pass", "notice"
	if !s.Pass {
		result, prio = "drift", "warning"
	}
	summary := fmt.Sprintf("result=%s percent=%.1f passed=%d failed=%d excepted=%d evaluated=%d notapplicable=%d new_failures=%d fixed=%d",
		result, s.Percent, s.Passed, len(s.Failed), len(s.ExceptedFails), s.Evaluated, s.NotApplicable, len(newFails), len(fixed))
	reboot := rebootRequired(c, run)
	if reboot != nil {
		summary += fmt.Sprintf(" reboot_required=%t", *reboot)
	}
	if s.Reason != "" {
		summary += fmt.Sprintf(" reason=%q", s.Reason)
	}
	if err := log(prio, summary); err != nil {
		return err
	}
	for i, id := range s.Failed {
		if i == c.MaxRuleLines {
			if err := log(prio, fmt.Sprintf("result=drift rule_lines_truncated=%d", len(s.Failed)-i)); err != nil {
				return err
			}
			break
		}
		state := "still_failing"
		if slices.Contains(newFails, id) {
			state = "new"
		}
		if err := log(prio, fmt.Sprintf("result=drift rule=%s state=%s", id, state)); err != nil {
			return err
		}
	}

	at := now().UTC()
	sb, err := json.MarshalIndent(scanState{At: at, Result: result, Score: s}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(statePath, sb, 0o600); err != nil {
		return err
	}

	// Report to forge-api for the portal. A failure is logged, not fatal:
	// the scan ran and the SIEM has it; next week's report catches up.
	if c.Report == "" || c.HTTP == nil {
		return nil
	}
	rep := complianceReport{ScannedAt: at, Result: result, Percent: s.Percent, Passed: s.Passed,
		Evaluated: s.Evaluated, NotApplicable: s.NotApplicable, Excepted: len(s.ExceptedFails),
		Failed: s.Failed, Reason: s.Reason, RebootRequired: reboot}
	switch err := postReport(c.HTTP, c.Report, rep, c.RetryDelay); {
	case err == nil:
		fmt.Println("forge-agent scan: reported to forge-api")
	case errors.Is(err, errNoReportGrant):
		fmt.Println("forge-agent scan: no report grant; not reporting to forge-api")
	default:
		_ = log("warning", fmt.Sprintf("report=failed reason=%q", err.Error()))
	}
	return nil
}

// rebootRequired says whether installed updates (automatic security updates
// included) wait for a reboot, or nil when this host cannot tell. Debian
// family: the flag file exists. RHEL family: `needs-restarting -r` exits 1
// when a reboot is needed and 0 when not.
func rebootRequired(c scanConfig, run runFunc) *bool {
	yes, no := true, false
	if c.RebootFlag != "" {
		if _, err := os.Stat(c.RebootFlag); err == nil {
			return &yes
		}
	}
	if c.DebianMarker != "" {
		if _, err := os.Stat(c.DebianMarker); err == nil {
			return &no
		}
	}
	if c.NeedsRestarting == "" {
		return nil
	}
	switch rc, err := run(c.NeedsRestarting, "-r"); {
	case err != nil:
		return nil
	case rc == 1:
		return &yes
	case rc == 0:
		return &no
	}
	return nil
}

func reportError(log logFunc, msg string) error {
	_ = log("err", "result=error reason="+fmt.Sprintf("%q", msg))
	return errors.New("scan: " + msg)
}

// minus returns the items of a not in b.
func minus(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func execRun(name string, args ...string) (int, error) {
	cmd := exec.Command(name, args...) // #nosec G204 -- fixed binary; arguments are passed without a shell
	cmd.Stdout, cmd.Stderr = nil, os.Stderr
	err := cmd.Run()
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

// sysLog sends one line to syslog local5 (forwarded to the SIEM) through
// logger(1), which every supported distro ships.
func sysLog(priority, msg string) error {
	msg = strings.ReplaceAll(msg, "\n", " ")
	return exec.Command("logger", "-t", "forge-compliance", "-p", "local5."+priority, "--", msg).Run() // #nosec G204 -- fixed binary; arguments are passed without a shell
}
