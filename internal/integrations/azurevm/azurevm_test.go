package azurevm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const vmResource = "/subscriptions/12345678-1234-1234-1234-123456789012/resourceGroups/rg-forge/providers/Microsoft.Compute/virtualMachines/vm1"

type fakeARM struct {
	logins    atomic.Int32
	actions   []string
	startCode int    // status for the POST; default 200
	opStatus  string // final async status
	opMsg     string
	polls     atomic.Int32
	foreignOp bool
}

func (f *fakeARM) server(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("POST /tenant/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("client_secret") != "s" || r.Form.Get("grant_type") != "client_credentials" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.logins.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
	})
	mux.HandleFunc("POST "+vmResource+"/{action}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		if r.URL.Query().Get("api-version") != apiVersion {
			t.Errorf("api-version = %q", r.URL.Query().Get("api-version"))
		}
		f.actions = append(f.actions, r.PathValue("action"))
		code := f.startCode
		if code == 0 {
			code = http.StatusOK
		}
		if code == http.StatusAccepted {
			op := srv.URL + "/op/1"
			if f.foreignOp {
				op = "https://evil.example/op/1"
			}
			if f.opStatus != "" || f.foreignOp {
				w.Header().Set("Azure-AsyncOperation", op)
			}
		}
		w.WriteHeader(code)
	})
	mux.HandleFunc("GET /op/1", func(w http.ResponseWriter, r *http.Request) {
		st := "InProgress"
		if f.polls.Add(1) >= 2 {
			st = f.opStatus
		}
		json.NewEncoder(w).Encode(map[string]any{"status": st, "error": map[string]string{"message": f.opMsg}})
	})
	srv = httptest.NewServer(mux)
	return srv
}

func client(srv *httptest.Server) *Client {
	return &Client{TenantID: "tenant", ClientID: "c", ClientSecret: "s", ARM: srv.URL + "/", Login: srv.URL, HTTP: srv.Client(), PollEvery: time.Millisecond}
}

func TestActions(t *testing.T) {
	tests := []struct {
		name       string
		fake       func(*fakeARM)
		do         func(*Client) error
		id         string
		wantErr    string
		wantAction string
	}{
		{name: "stop sync", do: func(c *Client) error { return c.Stop(context.Background(), vmResource) }, wantAction: "deallocate"},
		{name: "start sync", do: func(c *Client) error { return c.Start(context.Background(), vmResource) }, wantAction: "start"},
		{name: "accepted without op", fake: func(f *fakeARM) { f.startCode = 202 }, do: func(c *Client) error { return c.Stop(context.Background(), vmResource) }, wantAction: "deallocate"},
		{name: "async succeeds", fake: func(f *fakeARM) { f.startCode = 202; f.opStatus = "Succeeded" }, do: func(c *Client) error { return c.Stop(context.Background(), vmResource) }, wantAction: "deallocate"},
		{name: "async fails", fake: func(f *fakeARM) { f.startCode = 202; f.opStatus = "Failed"; f.opMsg = "quota" }, do: func(c *Client) error { return c.Start(context.Background(), vmResource) }, wantErr: "failed: quota", wantAction: "start"},
		{name: "async canceled", fake: func(f *fakeARM) { f.startCode = 202; f.opStatus = "Canceled" }, do: func(c *Client) error { return c.Start(context.Background(), vmResource) }, wantErr: "canceled", wantAction: "start"},
		{name: "foreign async URL rejected", fake: func(f *fakeARM) { f.startCode = 202; f.foreignOp = true }, do: func(c *Client) error { return c.Stop(context.Background(), vmResource) }, wantErr: "unexpected async operation URL", wantAction: "deallocate"},
		{name: "http error", fake: func(f *fakeARM) { f.startCode = 409 }, do: func(c *Client) error { return c.Stop(context.Background(), vmResource) }, wantErr: "HTTP 409", wantAction: "deallocate"},
		{name: "invalid id", do: func(c *Client) error { return c.Stop(context.Background(), "/subscriptions/x") }, wantErr: "not a VM resource ID"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeARM{}
			if tc.fake != nil {
				tc.fake(f)
			}
			srv := f.server(t)
			defer srv.Close()
			err := tc.do(client(srv))
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if tc.wantAction == "" {
				if len(f.actions) != 0 {
					t.Fatalf("unexpected calls %v", f.actions)
				}
			} else if len(f.actions) != 1 || f.actions[0] != tc.wantAction {
				t.Fatalf("actions = %v, want [%s]", f.actions, tc.wantAction)
			}
		})
	}
}

func TestTokenCachedAndLoginFailure(t *testing.T) {
	f := &fakeARM{}
	srv := f.server(t)
	defer srv.Close()
	c := client(srv)
	for range 3 {
		if err := c.Start(context.Background(), vmResource); err != nil {
			t.Fatal(err)
		}
	}
	if f.logins.Load() != 1 {
		t.Errorf("logins = %d, want 1", f.logins.Load())
	}
	bad := client(srv)
	bad.ClientSecret = "wrong"
	if err := bad.Start(context.Background(), vmResource); err == nil || !strings.Contains(err.Error(), "azure login") {
		t.Fatalf("err = %v", err)
	}
}

func TestPollHonoursContext(t *testing.T) {
	f := &fakeARM{startCode: 202, opStatus: "InProgress"}
	srv := f.server(t)
	defer srv.Close()
	c := client(srv)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.Stop(ctx, vmResource); err == nil {
		t.Fatal("expected context error")
	}
}
