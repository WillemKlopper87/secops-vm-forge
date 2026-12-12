package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/httpx"
)

func TestNotify(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   int // expected StatusError code, 0 = success
	}{
		{"delivered", http.StatusOK, 0},
		{"server error", http.StatusInternalServerError, 500},
		{"not found", http.StatusNotFound, 404},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string]string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("method = %s", r.Method)
				}
				json.NewDecoder(r.Body).Decode(&got)
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			err := Notifier{URL: srv.URL, HTTP: srv.Client()}.Notify(context.Background(), "alice", "VM expiring", "in 1 day")
			if tc.want == 0 {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var se *httpx.StatusError
				if !errors.As(err, &se) || se.Code != tc.want {
					t.Fatalf("err = %v", err)
				}
			}
			if want := "*VM expiring*\nfor: alice\nin 1 day"; got["text"] != want {
				t.Fatalf("text = %q, want %q", got["text"], want)
			}
		})
	}
}

func TestNotifyBadURL(t *testing.T) {
	if err := (Notifier{URL: "://bad"}).Notify(context.Background(), "a", "b", "c"); err == nil {
		t.Fatal("expected error")
	}
}
