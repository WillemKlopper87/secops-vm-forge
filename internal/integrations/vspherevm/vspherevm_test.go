package vspherevm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeVC struct {
	logins   atomic.Int32
	powers   atomic.Int32
	expire   bool   // first power call returns 401
	powerErr int    // status to return from power, 0 = 200
	body     string // body for powerErr
	lastPath string
}

func (f *fakeVC) server(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/session", func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		if u != "svc" || p != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n := f.logins.Add(1)
		w.Write([]byte(`"sess` + string(rune('0'+n)) + `"`))
	})
	mux.HandleFunc("POST /api/vcenter/vm/{vm}/power", func(w http.ResponseWriter, r *http.Request) {
		n := f.powers.Add(1)
		f.lastPath = r.URL.Path + "?" + r.URL.RawQuery
		if f.expire && n == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if f.expire && r.Header.Get("vmware-api-session-id") != "sess2" {
			t.Errorf("retry used stale session %q", r.Header.Get("vmware-api-session-id"))
		}
		if f.powerErr != 0 {
			w.WriteHeader(f.powerErr)
			w.Write([]byte(f.body))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return httptest.NewTLSServer(mux)
}

func TestPower(t *testing.T) {
	tests := []struct {
		name      string
		fake      func(*fakeVC)
		call      func(*Client) error
		wantErr   string
		wantPath  string
		wantLogin int32
	}{
		{name: "stop", call: func(c *Client) error { return c.Stop(context.Background(), "vm-42") }, wantPath: "/api/vcenter/vm/vm-42/power?action=stop", wantLogin: 1},
		{name: "start", call: func(c *Client) error { return c.Start(context.Background(), "vm-42") }, wantPath: "/api/vcenter/vm/vm-42/power?action=start", wantLogin: 1},
		{name: "session expired relogs in", fake: func(f *fakeVC) { f.expire = true }, call: func(c *Client) error { return c.Stop(context.Background(), "vm-1") }, wantLogin: 2, wantPath: "/api/vcenter/vm/vm-1/power?action=stop"},
		{name: "already in state is ok", fake: func(f *fakeVC) { f.powerErr = 400; f.body = `{"error_type":"ALREADY_IN_DESIRED_STATE"}` }, call: func(c *Client) error { return c.Stop(context.Background(), "vm-1") }, wantLogin: 1},
		{name: "other 400 fails", fake: func(f *fakeVC) { f.powerErr = 400; f.body = "bad" }, call: func(c *Client) error { return c.Stop(context.Background(), "vm-1") }, wantErr: "HTTP 400", wantLogin: 1},
		{name: "500 fails", fake: func(f *fakeVC) { f.powerErr = 500 }, call: func(c *Client) error { return c.Start(context.Background(), "vm-1") }, wantErr: "HTTP 500", wantLogin: 1},
		{name: "bad moid rejected", call: func(c *Client) error { return c.Stop(context.Background(), "../x") }, wantErr: "not a VM managed object ID"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeVC{}
			if tc.fake != nil {
				tc.fake(f)
			}
			srv := f.server(t)
			defer srv.Close()
			c := &Client{Server: srv.URL, User: "svc", Password: "pw", HTTP: srv.Client()}
			err := tc.call(c)
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if got := f.logins.Load(); got != tc.wantLogin {
				t.Errorf("logins = %d, want %d", got, tc.wantLogin)
			}
			if tc.wantPath != "" && f.lastPath != tc.wantPath {
				t.Errorf("path = %q, want %q", f.lastPath, tc.wantPath)
			}
		})
	}
}

func TestLoginFailureAndSessionReuse(t *testing.T) {
	f := &fakeVC{}
	srv := f.server(t)
	defer srv.Close()
	bad := &Client{Server: srv.URL, User: "svc", Password: "wrong", HTTP: srv.Client()}
	if err := bad.Stop(context.Background(), "vm-1"); err == nil || !strings.Contains(err.Error(), "vcenter login") {
		t.Fatalf("err = %v", err)
	}
	c := &Client{Server: strings.TrimPrefix(srv.URL, "https://") + "/", User: "svc", Password: "pw", HTTP: srv.Client()}
	for range 3 {
		if err := c.Stop(context.Background(), "vm-1"); err != nil {
			t.Fatal(err)
		}
	}
	if f.logins.Load() != 1 {
		t.Errorf("logins = %d, want 1 (session cached)", f.logins.Load())
	}
}
