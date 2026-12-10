package api

// Weekly compliance reports from running VMs (forge-agent scan).
//
// Authentication: at provisioning the agent generates a random secret, keeps
// it root-only and sends only its SHA-256 in the callback body. The callback
// is bound to its body digest, so a replay (the one-time callback token is
// readable from user-data for its 2 h life) cannot register another key, and
// nothing that could authenticate a report ever leaves the VM in a response
// or user-data. Reports carry the secret; forge-api compares its hash with
// the registered one and stops accepting it once the VM is inactive.
//
// The report is the VM's own account of itself: root on the VM could send a
// false one. It is for visibility (portal, API, audit on change); the SIEM
// receives the same lines independently from the host's forwarder.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

const (
	maxReportBody   = 1 << 20
	maxFailedRules  = 5000
	maxReportReason = 500
	maxScanAge      = 35 * 24 * time.Hour
	maxClockSkew    = 10 * time.Minute
)

var (
	ruleIDRe    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,256}$`)
	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ReportGrant is returned in the callback response when the VM registered a
// report key: where to send weekly reports (relative to the API origin).
type ReportGrant struct {
	Path string `json:"path"`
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
	// RebootRequired: installed updates wait for a reboot. Omitted by
	// agents that predate it or could not tell.
	RebootRequired *bool `json:"rebootRequired,omitempty"`
}

func reportGrant(requestID string) ReportGrant {
	return ReportGrant{Path: "/api/v1/compliance/" + requestID}
}

// reportAuthorized checks the bearer secret against the registered hash.
// Every failure looks the same to the caller.
func (s *Server) reportAuthorized(r *http.Request, id string) (bool, error) {
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || secret == "" {
		return false, nil
	}
	want, err := s.Store.ReportKey(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || want == "" {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	got := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(got[:])), []byte(want)) == 1, nil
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
// secret, not OIDC.
func (s *Server) compliance(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	switch ok, err := s.reportAuthorized(r, id); {
	case err != nil:
		s.internal(w, err)
		return
	case !ok:
		writeErr(w, http.StatusUnauthorized, "invalid report credential")
		return
	}
	rec, err := s.Store.Get(r.Context(), id)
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
		RebootRequired: rep.RebootRequired,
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
	s.Log.Info("compliance report", "request", id, "result", rep.Result, "failed", len(rep.Failed), "changed", changed)
	w.WriteHeader(http.StatusNoContent)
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
