package api

// Weekly compliance reports from running VMs (forge-agent scan).
//
// A VM gets its first report token in the callback response, never in
// user-data: user-data stays readable from the cloud metadata service by any
// local process for the VM's life. Every accepted report returns a fresh
// token, so a VM that reports weekly never runs out; one that stays off
// longer than DefaultReportTTL stops reporting, which the portal shows as a
// stale scan.
//
// The report is the VM's own account of itself: root on the VM could send a
// false one. It is for visibility (portal, API, audit on change); the SIEM
// receives the same lines independently from the host's forwarder.

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/WillemKlopper87/secops-vm-forge/internal/callbacktoken"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

// DefaultReportTTL is how long a report token stays valid; each accepted
// weekly report renews it.
const DefaultReportTTL = 180 * 24 * time.Hour

const (
	maxReportBody   = 1 << 20
	maxFailedRules  = 5000
	maxReportReason = 500
	maxScanAge      = 35 * 24 * time.Hour
	maxClockSkew    = 10 * time.Minute
)

var ruleIDRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,256}$`)

// ReportGrant is returned in the callback response and after every accepted
// report: where to send the next report and the token to send it with.
type ReportGrant struct {
	Path  string `json:"path"` // relative to the API origin
	Token string `json:"token"`
}

// ComplianceReport is the body forge-agent scan sends.
type ComplianceReport struct {
	ScannedAt     time.Time `json:"scannedAt"`
	Result        string    `json:"result"` // pass | drift
	Percent       float64   `json:"percent"`
	Passed        int       `json:"passed"`
	Evaluated     int       `json:"evaluated"`
	NotApplicable int       `json:"notApplicable"`
	Excepted      int       `json:"excepted"`
	Failed        []string  `json:"failed"`
	Reason        string    `json:"reason,omitempty"`
}

func (s *Server) reportTTL() time.Duration {
	if s.ReportTTL > 0 {
		return s.ReportTTL
	}
	return DefaultReportTTL
}

func (s *Server) reportGrant(requestID string) (ReportGrant, error) {
	tok, err := callbacktoken.IssueReport(s.CallbackKey, requestID, s.reportTTL(), s.now())
	return ReportGrant{Path: "/api/v1/compliance/" + requestID, Token: tok}, err
}

// validate checks the report and returns it with Failed sorted and deduplicated.
func (c ComplianceReport) validate(now time.Time) (ComplianceReport, error) {
	bad := func(msg string) (ComplianceReport, error) { return c, errors.New(msg) }
	switch {
	case c.Result != "pass" && c.Result != "drift":
		return bad("result must be pass or drift")
	case c.Result == "pass" && (len(c.Failed) > 0 || c.Reason != ""):
		return bad("a pass has no failed rules and no reason")
	case c.Result == "drift" && len(c.Failed) == 0 && c.Reason == "":
		return bad("drift needs failed rules or a reason")
	case c.ScannedAt.IsZero() || c.ScannedAt.After(now.Add(maxClockSkew)) || c.ScannedAt.Before(now.Add(-maxScanAge)):
		return bad("scannedAt missing, in the future or older than 35 days")
	case c.Percent < 0 || c.Percent > 100 || c.Passed < 0 || c.Evaluated < 0 || c.NotApplicable < 0 || c.Excepted < 0:
		return bad("counts must be non-negative and percent 0-100")
	case len(c.Failed) > maxFailedRules:
		return bad("too many failed rules")
	case len(c.Reason) > maxReportReason || strings.IndexFunc(c.Reason, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0:
		return bad("reason too long or not printable")
	}
	for _, id := range c.Failed {
		if !ruleIDRe.MatchString(id) {
			return bad("invalid rule ID")
		}
	}
	c.Failed = slices.Compact(slices.Sorted(slices.Values(c.Failed)))
	return c, nil
}

// compliance receives a VM's weekly report. Authenticated by the VM's report
// token, not OIDC.
func (s *Server) compliance(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || callbacktoken.VerifyReport(s.CallbackKey, tok, id, s.now()) != nil {
		writeErr(w, http.StatusUnauthorized, "invalid report token")
		return
	}
	rec, err := s.Store.Get(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown request")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	if !rec.Active {
		writeErr(w, http.StatusGone, "VM is no longer active")
		return
	}
	var body ComplianceReport
	if !decodeJSON(w, r, &body, maxReportBody) {
		return
	}
	now := s.now()
	rep, err := body.validate(now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	prev, err := s.Store.Compliance(r.Context(), []string{id})
	if err != nil {
		s.internal(w, err)
		return
	}
	changed, err := s.Store.RecordCompliance(r.Context(), store.HostCompliance{
		RequestID: id, ScannedAt: rep.ScannedAt.UTC(), ReceivedAt: now, Result: rep.Result,
		Percent: rep.Percent, Passed: rep.Passed, Evaluated: rep.Evaluated,
		NotApplicable: rep.NotApplicable, Excepted: rep.Excepted, Failed: rep.Failed, Reason: rep.Reason,
	})
	switch {
	case errors.Is(err, store.ErrStaleReport):
		writeErr(w, http.StatusConflict, "a newer scan is already recorded")
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	if changed {
		// Audit result changes only; every scan is in the SIEM.
		var newFails []string
		for _, f := range rep.Failed {
			if !slices.Contains(prev[id].Failed, f) {
				newFails = append(newFails, f)
			}
		}
		d, _ := json.Marshal(map[string]any{
			"scannedAt": rep.ScannedAt.UTC(), "percent": rep.Percent, "failed": len(rep.Failed),
			"newFailures": newFails[:min(len(newFails), 20)], "reason": rep.Reason,
		})
		if err := s.Store.Audit(r.Context(), store.AuditEvent{At: now, Actor: "host:" + rec.Hostname,
			Action: "compliance-" + rep.Result, RequestID: id, Detail: d}); err != nil {
			s.internal(w, err)
			return
		}
	}
	grant, err := s.reportGrant(id)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.Log.Info("compliance report", "request", id, "result", rep.Result, "failed", len(rep.Failed), "changed", changed)
	writeJSON(w, http.StatusOK, grant)
}

// complianceStatus returns the latest weekly scan for a visible request.
func (s *Server) complianceStatus(w http.ResponseWriter, r *http.Request, id Identity) {
	rec, err := s.Visible(r.Context(), id, r.PathValue("id"))
	if err != nil {
		s.writeResult(w, err, 0, nil)
		return
	}
	c, err := s.Store.Compliance(r.Context(), []string{rec.RequestID})
	if err != nil {
		s.internal(w, err)
		return
	}
	got, ok := c[rec.RequestID]
	if !ok {
		writeErr(w, http.StatusNotFound, "no compliance report yet")
		return
	}
	writeJSON(w, http.StatusOK, got)
}
