package httpx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			io.WriteString(w, `{"name":"x"}`)
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/bad":
			io.WriteString(w, "{not json")
		case "/big":
			w.WriteHeader(http.StatusBadGateway)
			io.WriteString(w, strings.Repeat("a", 800))
		default:
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, "nope")
		}
	}))
	defer srv.Close()

	tests := []struct {
		name     string
		path     string
		wantCode int // 0 = no StatusError expected
		wantErr  string
		wantName string
	}{
		{name: "ok decodes", path: "/ok", wantName: "x"},
		{name: "empty body ok", path: "/empty"},
		{name: "bad json", path: "/bad", wantErr: "decode /bad response"},
		{name: "status error", path: "/forbidden?secret=1", wantCode: 403, wantErr: "HTTP 403: nope"},
		{name: "body truncated", path: "/big", wantCode: 502},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, srv.URL+tc.path, nil)
			var out struct{ Name string }
			err := Do(srv.Client(), req, &out)
			if tc.wantCode == 0 && tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if out.Name != tc.wantName {
					t.Fatalf("name = %q", out.Name)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if tc.wantCode != 0 {
				var se *StatusError
				if !errors.As(err, &se) || se.Code != tc.wantCode {
					t.Fatalf("err = %v, want StatusError %d", err, tc.wantCode)
				}
				if strings.Contains(se.URL, "secret") {
					t.Errorf("query leaked into error URL: %s", se.URL)
				}
				if len(se.Body) > 504 { // 500 bytes + ellipsis
					t.Errorf("body not truncated: %d", len(se.Body))
				}
			}
		})
	}
}

func TestDoNilClientAndNetworkError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if err := Do(nil, req, nil); err == nil {
		t.Fatal("expected connection error")
	}
}

func TestJSONRequest(t *testing.T) {
	req, err := JSONRequest(context.Background(), http.MethodPost, "http://x/y", map[string]int{"a": 1})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	if string(b) != `{"a":1}` || req.Header.Get("Content-Type") != "application/json" || req.Header.Get("Accept") != "application/json" {
		t.Fatalf("body=%s headers=%v", b, req.Header)
	}
	req, _ = JSONRequest(context.Background(), http.MethodGet, "http://x/y", nil)
	if req.Body != nil || req.Header.Get("Content-Type") != "" {
		t.Fatal("nil body should have no content type")
	}
	if _, err := JSONRequest(context.Background(), "GET", "http://x", make(chan int)); err == nil {
		t.Fatal("expected marshal error")
	}
}
