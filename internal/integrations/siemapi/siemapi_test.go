package siemapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/siem"
)

const raw = `2026-11-25T10:00:00Z dev-box-01 {"@timestamp":"2026-11-25T10:00:00Z","host":"dev-box-01","program":"forge-verify","message":"request_id=req-1 nonce=abc123","forge_request_id":"req-1"}`

func TestSplunk(t *testing.T) {
	var found bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/services/search/jobs/export" || r.Header.Get("Authorization") != "Bearer tkn" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		r.ParseForm()
		spl := r.Form.Get("search")
		if !strings.Contains(spl, `index=linux_hosts`) || !strings.Contains(spl, `"request_id=req-1 nonce=abc123"`) {
			t.Errorf("SPL = %q", spl)
		}
		fmt.Fprintln(w, `{"preview":false,"offset":0,"lastrow":false}`)
		if found {
			b, _ := json.Marshal(map[string]any{"result": map[string]any{"_raw": raw, "_indextime": "1795600000", "host": "10.1.2.3"}})
			fmt.Fprintln(w, string(b))
		}
	}))
	defer srv.Close()
	s := &Splunk{BaseURL: srv.URL, Token: "tkn", Index: "linux_hosts"}

	if _, err := s.FindNonce(context.Background(), "dev-box-01", "req-1", "abc123"); !errors.Is(err, siem.ErrNotFound) {
		t.Fatalf("before indexing: want ErrNotFound, got %v", err)
	}
	found = true
	h, err := siem.Verify(context.Background(), s, "dev-box-01", "req-1", "abc123")
	if err != nil {
		t.Fatal(err)
	}
	if h.Host != "dev-box-01" || h.IndexedAt.Unix() != 1795600000 {
		t.Fatalf("hit = %+v (host must come from the forwarded JSON, not Splunk's relay IP)", h)
	}
	if _, err := s.FindNonce(context.Background(), "dev-box-01", `req-1" OR *`, "abc"); err == nil {
		t.Fatal("SPL injection accepted")
	}
}

func TestElastic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/logs-linux-*/_search" || r.Header.Get("Authorization") != "ApiKey k" {
			t.Errorf("path %q auth %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var q map[string]any
		json.NewDecoder(r.Body).Decode(&q)
		b, _ := json.Marshal(q)
		if !strings.Contains(string(b), `"message":"request_id=req-1 nonce=abc123"`) {
			t.Errorf("query = %s", b)
		}
		fmt.Fprint(w, `{"hits":{"hits":[{"_source":{"@timestamp":"2026-11-25T10:00:00Z","host":"other-host","message":"request_id=req-1 nonce=abc123"}}]}}`)
	}))
	defer srv.Close()
	e := &Elastic{BaseURL: srv.URL, APIKey: "k", Index: "logs-linux-*"}
	// The nonce arrived from the wrong host: the gate must refuse.
	if _, err := siem.Verify(context.Background(), e, "dev-box-01", "req-1", "abc123"); err == nil {
		t.Fatal("nonce from another host accepted")
	}
}

func TestLastEvent(t *testing.T) {
	line := func(host string, idx int64) string {
		raw := `{"@timestamp":"x","host":"` + host + `","message":"m"}`
		b, _ := json.Marshal(map[string]any{"result": map[string]any{"_raw": "2026 relay " + raw, "_indextime": fmt.Sprint(idx)}})
		return string(b)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if strings.HasSuffix(r.URL.Path, "/_search") {
			fmt.Fprint(w, `{"hits":{"hits":[{"_source":{"@timestamp":"2026-11-25T10:00:00Z","host":"dev-box-01","message":"x"}}]}}`)
			return
		}
		fmt.Fprintln(w, line("dev-box-01-other", 1795600900)) // substring match on a different host
		fmt.Fprintln(w, line("dev-box-01", 1795600100))
		fmt.Fprintln(w, line("dev-box-01", 1795600500))
	}))
	defer srv.Close()
	ctx := context.Background()
	s := &Splunk{BaseURL: srv.URL, Token: "t", Index: "linux_hosts"}
	got, err := s.LastEvent(ctx, "dev-box-01", time.Now().Add(-30*time.Minute))
	if err != nil || got.Unix() != 1795600500 {
		t.Fatalf("splunk newest event for exact host: %v %v", got, err)
	}
	if _, err := s.LastEvent(ctx, "x\" OR *", time.Now()); err == nil {
		t.Fatal("SPL injection accepted")
	}
	e := &Elastic{BaseURL: srv.URL, APIKey: "k", Index: "logs"}
	if got, err := e.LastEvent(ctx, "dev-box-01", time.Now()); err != nil || got.IsZero() {
		t.Fatalf("elastic: %v %v", got, err)
	}
	if _, err := e.LastEvent(ctx, "other-host", time.Now()); !errors.Is(err, siem.ErrNotFound) {
		t.Fatalf("elastic hit for a different host must not count: %v", err)
	}
}
