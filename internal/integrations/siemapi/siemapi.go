// Package siemapi implements siem.Searcher for Splunk and Elastic. Both look
// for the exact nonce line the VM logged, in events forwarded by the image's
// rsyslog JSON template (fields: host, program, message, forge_*).
//
// Use a read-only account scoped to the Linux host index. Microsoft Sentinel
// would be a third implementation over the Log Analytics query API.
package siemapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/siem"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/httpx"
)

// Values are interpolated into SPL / used as phrases; only allow what
// request IDs, nonces and hostnames can contain.
var safeToken = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)

func checkInputs(hostname, requestID, nonce string) error {
	for _, v := range []string{hostname, requestID, nonce} {
		if !safeToken.MatchString(v) {
			return fmt.Errorf("siem: refusing unsafe search value %q", v)
		}
	}
	return nil
}

// forwarded is the JSON shape produced by rsyslogmeta.Render.
type forwarded struct {
	Host      string `json:"host"`
	Message   string `json:"message"`
	Timestamp string `json:"@timestamp"`
}

// ---- Splunk -------------------------------------------------------------

type Splunk struct {
	BaseURL  string // https://splunk.internal:8089
	Token    string // Splunk authentication token (Bearer)
	Index    string // e.g. linux_hosts
	Lookback time.Duration
	HTTP     *http.Client
}

func (s *Splunk) FindNonce(ctx context.Context, hostname, requestID, nonce string) (siem.Hit, error) {
	if err := checkInputs(hostname, requestID, nonce); err != nil {
		return siem.Hit{}, err
	}
	if !safeToken.MatchString(strings.ReplaceAll(s.Index, "_", "-")) {
		return siem.Hit{}, fmt.Errorf("siem: bad index name %q", s.Index)
	}
	lb := s.Lookback
	if lb == 0 {
		lb = time.Hour
	}
	line := siem.NonceLine(requestID, nonce)
	spl := fmt.Sprintf(`search index=%s earliest=-%ds "%s" | head 5 | fields _raw, _indextime, host`, s.Index, int(lb.Seconds()), line)
	form := url.Values{"search": {spl}, "output_mode": {"json"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(s.BaseURL, "/")+"/services/search/jobs/export", strings.NewReader(form.Encode()))
	if err != nil {
		return siem.Hit{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+s.Token)

	// The export endpoint streams one JSON object per line.
	c := s.HTTP
	if c == nil {
		c = httpx.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return siem.Hit{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return siem.Hit{}, fmt.Errorf("splunk export: HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var row struct {
			Result struct {
				Raw       string `json:"_raw"`
				IndexTime string `json:"_indextime"`
			} `json:"result"`
		}
		if json.Unmarshal(bytes.TrimSpace(sc.Bytes()), &row) != nil || !strings.Contains(row.Result.Raw, line) {
			continue
		}
		return hitFromRaw(row.Result.Raw, row.Result.IndexTime), nil
	}
	if err := sc.Err(); err != nil {
		return siem.Hit{}, err
	}
	return siem.Hit{}, siem.ErrNotFound
}

func hitFromRaw(raw, indexTime string) siem.Hit {
	h := siem.Hit{Raw: raw, IndexedAt: time.Now().UTC()}
	var f forwarded
	// _raw is the JSON line from rsyslog; use its host (the VM's own
	// hostname) rather than Splunk's host field (may be an IP or relay).
	if i := strings.IndexByte(raw, '{'); i >= 0 && json.Unmarshal([]byte(raw[i:]), &f) == nil {
		h.Host = f.Host
	}
	var sec int64
	if _, err := fmt.Sscan(indexTime, &sec); err == nil && sec > 0 {
		h.IndexedAt = time.Unix(sec, 0).UTC()
	}
	return h
}

// ---- Elastic ------------------------------------------------------------

type Elastic struct {
	BaseURL  string // https://es.internal:9200
	APIKey   string // base64 id:key
	Index    string // index or data stream pattern, e.g. logs-linux-*
	Lookback time.Duration
	HTTP     *http.Client
}

func (e *Elastic) FindNonce(ctx context.Context, hostname, requestID, nonce string) (siem.Hit, error) {
	if err := checkInputs(hostname, requestID, nonce); err != nil {
		return siem.Hit{}, err
	}
	lb := e.Lookback
	if lb == 0 {
		lb = time.Hour
	}
	line := siem.NonceLine(requestID, nonce)
	q := map[string]any{
		"size": 1,
		"sort": []any{map[string]any{"@timestamp": "desc"}},
		"query": map[string]any{"bool": map[string]any{"filter": []any{
			map[string]any{"match_phrase": map[string]any{"message": line}},
			map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": fmt.Sprintf("now-%ds", int(lb.Seconds()))}}},
		}}},
	}
	req, err := httpx.JSONRequest(ctx, http.MethodPost,
		strings.TrimRight(e.BaseURL, "/")+"/"+url.PathEscape(e.Index)+"/_search", q)
	if err != nil {
		return siem.Hit{}, err
	}
	req.Header.Set("Authorization", "ApiKey "+e.APIKey)
	var res struct {
		Hits struct {
			Hits []struct {
				Source forwarded `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := httpx.Do(e.HTTP, req, &res); err != nil {
		return siem.Hit{}, err
	}
	for _, h := range res.Hits.Hits {
		if strings.Contains(h.Source.Message, line) {
			ts, _ := time.Parse(time.RFC3339, h.Source.Timestamp)
			return siem.Hit{IndexedAt: ts, Host: h.Source.Host, Raw: h.Source.Message}, nil
		}
	}
	return siem.Hit{}, siem.ErrNotFound
}

// LastEvent implements siem.Searcher for the fleet health check.
func (s *Splunk) LastEvent(ctx context.Context, hostname string, since time.Time) (time.Time, error) {
	if !safeToken.MatchString(hostname) {
		return time.Time{}, fmt.Errorf("siem: refusing unsafe hostname %q", hostname)
	}
	secs := int(time.Since(since).Seconds())
	if secs < 60 {
		secs = 60
	}
	// Match the forwarded JSON's own host field, not Splunk's (relay) host.
	spl := fmt.Sprintf(`search index=%s earliest=-%ds "%s" | head 20 | fields _raw, _indextime`, s.Index, secs, hostname)
	form := url.Values{"search": {spl}, "output_mode": {"json"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(s.BaseURL, "/")+"/services/search/jobs/export", strings.NewReader(form.Encode()))
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+s.Token)
	c := s.HTTP
	if c == nil {
		c = httpx.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, fmt.Errorf("splunk export: HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	var newest time.Time
	for sc.Scan() {
		var row struct {
			Result struct {
				Raw       string `json:"_raw"`
				IndexTime string `json:"_indextime"`
			} `json:"result"`
		}
		if json.Unmarshal(bytes.TrimSpace(sc.Bytes()), &row) != nil || row.Result.Raw == "" {
			continue
		}
		if h := hitFromRaw(row.Result.Raw, row.Result.IndexTime); h.Host == hostname && h.IndexedAt.After(newest) {
			newest = h.IndexedAt
		}
	}
	if newest.IsZero() {
		return newest, siem.ErrNotFound
	}
	return newest, sc.Err()
}

// LastEvent implements siem.Searcher for the fleet health check.
func (e *Elastic) LastEvent(ctx context.Context, hostname string, since time.Time) (time.Time, error) {
	if !safeToken.MatchString(hostname) {
		return time.Time{}, fmt.Errorf("siem: refusing unsafe hostname %q", hostname)
	}
	q := map[string]any{
		"size":    1,
		"sort":    []any{map[string]any{"@timestamp": "desc"}},
		"_source": []string{"@timestamp", "host"},
		"query": map[string]any{"bool": map[string]any{"filter": []any{
			map[string]any{"match_phrase": map[string]any{"host": hostname}},
			map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": since.UTC().Format(time.RFC3339)}}},
		}}},
	}
	req, err := httpx.JSONRequest(ctx, http.MethodPost, strings.TrimRight(e.BaseURL, "/")+"/"+url.PathEscape(e.Index)+"/_search", q)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Authorization", "ApiKey "+e.APIKey)
	var res struct {
		Hits struct {
			Hits []struct {
				Source forwarded `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := httpx.Do(e.HTTP, req, &res); err != nil {
		return time.Time{}, err
	}
	for _, h := range res.Hits.Hits {
		if h.Source.Host == hostname {
			if ts, err := time.Parse(time.RFC3339, h.Source.Timestamp); err == nil {
				return ts, nil
			}
		}
	}
	return time.Time{}, siem.ErrNotFound
}
