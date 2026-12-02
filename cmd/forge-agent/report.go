package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ---- compliance reports to forge-api ------------------------------------------

// reportFile (/etc/forge/report.json, root only) holds where the weekly scan
// reports and the token to use. The callback response provides the first
// one and every accepted report replaces it, so it never sits in user-data.
type reportFile struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

// reportGrant is what forge-api returns: a path on the API origin and a token.
type reportGrant struct {
	Path  string `json:"path"`
	Token string `json:"token"`
}

const reportPathPrefix = "/api/v1/compliance/"

// saveReportGrant resolves the grant against base (the URL the response came
// from; the report must go to the same origin) and writes it atomically.
func saveReportGrant(base string, g reportGrant, path string) error {
	b, err := url.Parse(base)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(g.Path, reportPathPrefix) || g.Token == "" || strings.ContainsAny(g.Token, " \r\n") {
		return errors.New("report grant: unexpected path or token")
	}
	u := b.ResolveReference(&url.URL{Path: g.Path})
	if u.Host != b.Host || u.Scheme != b.Scheme {
		return errors.New("report grant: other origin")
	}
	data, err := json.Marshal(reportFile{URL: u.String(), Token: g.Token})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// complianceReport mirrors api.ComplianceReport.
type complianceReport struct {
	ScannedAt     time.Time `json:"scannedAt"`
	Result        string    `json:"result"`
	Percent       float64   `json:"percent"`
	Passed        int       `json:"passed"`
	Evaluated     int       `json:"evaluated"`
	NotApplicable int       `json:"notApplicable"`
	Excepted      int       `json:"excepted"`
	Failed        []string  `json:"failed"`
	Reason        string    `json:"reason,omitempty"`
}

// errReportGone: forge-api no longer accepts reports for this VM.
var errReportGone = errors.New("forge-api: VM no longer active")

// postReport sends rep with the token in path, retrying server errors, and
// stores the renewed token. A missing file means the VM has no grant (it was
// provisioned before reports existed, or the callback never succeeded).
func postReport(c *http.Client, path string, rep complianceReport, retryDelay time.Duration) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil {
		return err
	}
	var rf reportFile
	if err := json.Unmarshal(b, &rf); err != nil || rf.URL == "" || rf.Token == "" {
		return fmt.Errorf("%s: unreadable", path)
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := range 3 {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*attempt) * retryDelay)
		}
		req, _ := http.NewRequest(http.MethodPost, rf.URL, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+rf.Token)
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusOK:
			var g reportGrant
			if err := json.Unmarshal(data, &g); err != nil {
				return fmt.Errorf("report accepted, renewal unreadable: %w", err)
			}
			return saveReportGrant(rf.URL, g, path)
		case resp.StatusCode == http.StatusGone:
			return errReportGone
		case resp.StatusCode >= 500:
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		default: // 4xx: retrying will not help
			return fmt.Errorf("report rejected: HTTP %d %s", resp.StatusCode, bytes.TrimSpace(data))
		}
	}
	return lastErr
}
