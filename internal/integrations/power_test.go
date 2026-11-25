package integrations_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/azurevm"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/vspherevm"
)

const azVM = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-forge/providers/Microsoft.Compute/virtualMachines/wks-analyst-01"

func TestAzureDeallocateWaitsForOperation(t *testing.T) {
	var polls atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			r.ParseForm()
			if r.Form.Get("scope") != srv.URL+"/.default" || r.Form.Get("client_secret") != "s" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.Method == http.MethodPost && r.URL.Path == azVM+"/deallocate":
			if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Query().Get("api-version") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Azure-AsyncOperation", srv.URL+"/ops/1")
			w.WriteHeader(http.StatusAccepted)
		case r.URL.Path == "/ops/1":
			status := "InProgress"
			if polls.Add(1) >= 3 {
				status = "Succeeded"
			}
			fmt.Fprintf(w, `{"status":%q}`, status)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := &azurevm.Client{TenantID: "t", ClientID: "c", ClientSecret: "s", ARM: srv.URL, Login: srv.URL, PollEvery: time.Millisecond}
	if err := c.Stop(context.Background(), azVM); err != nil {
		t.Fatal(err)
	}
	if polls.Load() != 3 {
		t.Fatalf("returned before the operation finished (polls=%d)", polls.Load())
	}
	if err := c.Stop(context.Background(), "/subscriptions/x/../../evil"); err == nil {
		t.Fatal("non-VM resource ID accepted")
	}
}

func TestVSpherePowerWithSessionRefresh(t *testing.T) {
	var logins atomic.Int32
	var calls []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/session":
			if u, p, ok := r.BasicAuth(); !ok || u != "svc" || p != "pw" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `"session-%d"`, logins.Add(1))
		case r.URL.Path == "/api/vcenter/vm/vm-42/power":
			sid := r.Header.Get("vmware-api-session-id")
			calls = append(calls, r.URL.Query().Get("action")+"@"+sid)
			switch {
			case sid == "session-1" && len(calls) == 2:
				w.WriteHeader(http.StatusUnauthorized) // session expired mid-way
			case r.URL.Query().Get("action") == "start" && sid == "session-2" && len(calls) == 4:
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error_type":"ALREADY_IN_DESIRED_STATE"}`)
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}
	}))
	defer srv.Close()
	c := &vspherevm.Client{Server: strings.TrimPrefix(srv.URL, "https://"), User: "svc", Password: "pw", HTTP: srv.Client()}
	ctx := context.Background()
	if err := c.Stop(ctx, "vm-42"); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(ctx, "vm-42"); err != nil {
		t.Fatalf("start after expired session: %v", err)
	}
	if err := c.Start(ctx, "vm-42"); err != nil {
		t.Fatalf("already running must be fine: %v", err)
	}
	if logins.Load() != 2 {
		t.Fatalf("logins = %d, want 2 (one re-login after 401)", logins.Load())
	}
	if err := c.Stop(ctx, "vm-1;rm"); err == nil {
		t.Fatal("bad moid accepted")
	}
}
