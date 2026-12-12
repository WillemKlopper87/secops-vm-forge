// Package httpx holds the small HTTP helpers shared by the REST integrations.
package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// DefaultClient has a sane timeout; integrations accept their own *http.Client.
var DefaultClient = &http.Client{Timeout: 30 * time.Second}

// StatusError is returned for non-2xx responses. Body is truncated and never
// includes request credentials.
type StatusError struct {
	Method, URL string
	Code        int
	Body        string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.URL, e.Code, e.Body)
}

// Do sends req, checks the status, and decodes a JSON response into out (if non-nil).
func Do(c *http.Client, req *http.Request, out any) error {
	if c == nil {
		c = DefaultClient
	}
	resp, err := c.Do(req) // #nosec G704 -- URL is operator-configured (FORGE_URL/issuer/integration endpoint), not end-user input
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b := string(body)
		if len(b) > 500 {
			b = b[:500] + "…"
		}
		u := *req.URL
		u.RawQuery = "" // queries may hold search strings; keep errors short
		return &StatusError{Method: req.Method, URL: u.String(), Code: resp.StatusCode, Body: b}
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode %s response: %w", req.URL.Path, err)
	}
	return nil
}

// JSONRequest builds a request with a JSON body (nil body allowed).
func JSONRequest(ctx context.Context, method, url string, body any) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}
