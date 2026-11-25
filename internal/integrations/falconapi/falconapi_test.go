package falconapi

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

func fakeFalcon(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var tokens atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("client_id") != "id" || r.Form.Get("client_secret") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n := tokens.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok" + string(rune('0'+n)), "expires_in": 1799})
	})
	auth := func(r *http.Request) bool { return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok") }
	mux.HandleFunc("GET /devices/queries/devices/v1", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f := r.URL.Query().Get("filter")
		if !strings.HasPrefix(f, "hostname:'dev-box-01'+last_seen:>='") {
			t.Errorf("unexpected filter %q", f)
		}
		json.NewEncoder(w).Encode(map[string]any{"resources": []string{"0123456789abcdef0123456789abcdef"}})
	})
	mux.HandleFunc("GET /devices/entities/devices/v2", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query()["ids"]; len(got) != 1 {
			t.Errorf("ids = %v", got)
		}
		json.NewEncoder(w).Encode(map[string]any{"resources": []map[string]any{{
			"device_id": "0123456789abcdef0123456789abcdef", "hostname": "dev-box-01",
			"tags": []string{"SensorGroupingTags/forge/role/developer"}, "last_seen": "2026-11-25T10:00:00Z",
		}}})
	})
	mux.HandleFunc("POST /devices/entities/devices-actions/v2", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("action_name") != "hide_host" {
			t.Errorf("action %q", r.URL.Query().Get("action_name"))
		}
		var body struct{ IDs []string }
		json.NewDecoder(r.Body).Decode(&body)
		if len(body.IDs) != 1 {
			t.Errorf("hide body %+v", body)
		}
		w.WriteHeader(http.StatusAccepted)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &tokens
}

func TestFindAndHide(t *testing.T) {
	srv, tokens := fakeFalcon(t)
	c := &Client{BaseURL: srv.URL, ClientID: "id", ClientSecret: "secret"}
	devs, err := c.FindByHostname(context.Background(), "dev-box-01", time.Now().Add(-15*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].AID != "0123456789abcdef0123456789abcdef" || devs[0].LastSeen.IsZero() || len(devs[0].Tags) != 1 {
		t.Fatalf("devices: %+v", devs)
	}
	if err := c.Hide(context.Background(), devs[0].AID); err != nil {
		t.Fatal(err)
	}
	if n := tokens.Load(); n != 1 {
		t.Errorf("token fetched %d times; should be cached", n)
	}
}

func TestRejectsUnsafeInput(t *testing.T) {
	c := &Client{BaseURL: "http://unused"}
	if _, err := c.FindByHostname(context.Background(), "x' + platform_name:'Linux", time.Now()); err == nil {
		t.Fatal("FQL injection accepted")
	}
	if err := c.Hide(context.Background(), "../../x"); err == nil {
		t.Fatal("bad AID accepted")
	}
}

func TestBadCredentials(t *testing.T) {
	srv, _ := fakeFalcon(t)
	c := &Client{BaseURL: srv.URL, ClientID: "id", ClientSecret: "wrong"}
	_, err := c.FindByHostname(context.Background(), "dev-box-01", time.Now())
	if err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("want auth error without the secret in it, got %v", err)
	}
}
