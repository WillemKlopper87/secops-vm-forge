package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

// reportFile (/etc/forge/report.json, root only) holds the secret this VM
// generated for its weekly compliance reports and where to send them.
// forge-api only ever sees the secret's SHA-256 (in the callback body) until
// the first report, and the secret never appears in user-data or in any
// response, so neither a callback replay nor metadata access yields it.
type reportFile struct {
	URL    string `json:"url,omitempty"` // set from the callback response
	Secret string `json:"secret"`
}

// reportGrant is what the callback response carries: the report path on the
// API origin.
type reportGrant struct {
	Path string `json:"path"`
}

const reportPathPrefix = "/api/v1/compliance/"

func readReportFile(path string) (reportFile, error) {
	var rf reportFile
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return rf, err
	}
	if err := json.Unmarshal(b, &rf); err != nil || rf.Secret == "" {
		return rf, fmt.Errorf("%s: unreadable", path)
	}
	return rf, nil
}

func writeReportFile(path string, rf reportFile) error {
	data, err := json.Marshal(rf) // #nosec G117 -- field is intentionally sent to the API; never logged
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- non-secret output directory, world-readable by design
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// reportKeyHash returns the SHA-256 (hex) of this VM's report secret,
// creating the secret on first use. Reusing it keeps callback retries
// byte-identical, which forge-api requires.
func reportKeyHash(path string) (string, error) {
	rf, err := readReportFile(path)
	if errors.Is(err, os.ErrNotExist) {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		rf = reportFile{Secret: base64.RawURLEncoding.EncodeToString(b)}
		err = writeReportFile(path, rf)
	}
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(rf.Secret))
	return hex.EncodeToString(h[:]), nil
}

// saveReportURL resolves the grant against base (the URL the callback went
// to; reports must go to the same origin) and records it next to the secret.
func saveReportURL(base string, g reportGrant, path string) error {
	b, err := url.Parse(base)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(g.Path, reportPathPrefix) {
		return errors.New("report grant: unexpected path")
	}
	u := b.ResolveReference(&url.URL{Path: g.Path})
	if u.Host != b.Host || u.Scheme != b.Scheme {
		return errors.New("report grant: other origin")
	}
	rf, err := readReportFile(path)
	if err != nil {
		return err
	}
	rf.URL = u.String()
	return writeReportFile(path, rf)
}

// complianceReport mirrors api.ComplianceReport.
type complianceReport struct {
	ScannedAt      time.Time `json:"scannedAt"`
	Result         string    `json:"result"`
	Percent        float64   `json:"percent"`
	Passed         int       `json:"passed"`
	Evaluated      int       `json:"evaluated"`
	NotApplicable  int       `json:"notApplicable"`
	Excepted       int       `json:"excepted"`
	Failed         []string  `json:"failed"`
	Reason         string    `json:"reason,omitempty"`
	RebootRequired *bool     `json:"rebootRequired,omitempty"`
}

// errReportGone: forge-api no longer accepts reports for this VM.
var errReportGone = errors.New("forge-api: VM no longer active")

// errNoReportGrant: this VM cannot report (provisioned before reports
// existed, or its callback never succeeded).
var errNoReportGrant = errors.New("no report grant")

// postReport sends rep with the VM's secret, retrying server errors.
func postReport(c *http.Client, path string, rep complianceReport, retryDelay time.Duration) error {
	rf, err := readReportFile(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && rf.URL == "") {
		return errNoReportGrant
	}
	if err != nil {
		return err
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
		req.Header.Set("Authorization", "Bearer "+rf.Secret)
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close() // #nosec G104 -- best-effort close of read-only handle
		switch {
		case resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK:
			return nil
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
