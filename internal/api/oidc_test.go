package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/WillemKlopper87/secops-vm-forge/internal/api"
	"github.com/WillemKlopper87/secops-vm-forge/internal/artifacts"
	"github.com/WillemKlopper87/secops-vm-forge/internal/policy"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

// fakeIdP is a minimal OIDC provider: discovery, JWKS, authorization code
// with PKCE, signing real RS256 ID tokens.
type fakeIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	codes  map[string]authz
	claims map[string]any // claims for the next issued token
}

type authz struct{ nonce, challenge string }

func newIdP(t *testing.T) *fakeIdP {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := &fakeIdP{key: k, codes: map[string]authz{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize", "token_endpoint": p.srv.URL + "/token",
			"jwks_uri": p.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		a, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != a.challenge {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600,
			"id_token": p.token(t, map[string]any{"nonce": a.nonce})})
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

// token signs an ID token: defaults (web audience, pay team) overridden by extra.
func (p *fakeIdP) token(t *testing.T, extra map[string]any) string {
	claims := map[string]any{
		"iss": p.srv.URL, "sub": "u1", "aud": "forge-web", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"email": "A.van.der.Merwe@corp.io", "email_verified": true, "name": "Annelie",
		"groups": []string{"forge-team-pay", "unrelated-group"},
	}
	for k, v := range p.claims {
		claims[k] = v
	}
	for k, v := range extra {
		claims[k] = v
	}
	sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	b, _ := json.Marshal(claims)
	obj, err := sig.Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := obj.CompactSerialize()
	return s
}

func oidcServer(t *testing.T) (*httptest.Server, *fakeIdP, *http.Client) {
	idp := newIdP(t)
	pol, _ := policy.New(context.Background())
	s := &api.Server{
		Catalog: testutil.Catalog(t), Images: testutil.Images(t), Policy: pol,
		Store: store.NewMemory(), Workflows: &fakeWF{states: map[string]workflow.State{}}, Artifacts: artifacts.Dir{Root: t.TempDir()},
		CallbackKey: key, Quota: func(string) policy.Quota { return policy.Quota{MaxVMs: 3, MaxVCPU: 16} },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	auth, err := api.NewOIDC(context.Background(), api.OIDCConfig{
		Issuer: idp.srv.URL, WebClientID: "forge-web", WebClientSecret: "s3cret", CLIClientID: "forgectl",
		PublicURL: ts.URL, SessionKey: bytes.Repeat([]byte{7}, 32), Groups: api.GroupMapping{Prefix: "forge-"},
		EmailDomains: []string{"corp.io"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Auth = auth
	ts.Config.Handler = s.Handler()

	jar, _ := cookiejar.New(nil)
	c := ts.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return ts, idp, c
}

// login drives /auth/login -> (IdP authorize) -> /auth/callback.
func login(t *testing.T, ts *httptest.Server, idp *fakeIdP, c *http.Client, next string) *http.Response {
	t.Helper()
	resp, err := c.Get(ts.URL + "/auth/login?next=" + url.QueryEscape(next))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("login: %v %v", err, resp)
	}
	authURL, _ := url.Parse(resp.Header.Get("Location"))
	q := authURL.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
		t.Fatalf("authorize URL lacks PKCE/nonce: %s", authURL)
	}
	idp.mu.Lock()
	idp.codes["code-1"] = authz{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	idp.mu.Unlock()
	resp, err = c.Get(ts.URL + "/auth/callback?code=code-1&state=" + url.QueryEscape(q.Get("state")))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestBrowserLoginSessionAndCSRF(t *testing.T) {
	ts, idp, c := oidcServer(t)

	// Unauthenticated page -> login redirect preserving the path.
	resp, _ := c.Get(ts.URL + "/requests/new")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/auth/login?next=%2Frequests%2Fnew") {
		t.Fatalf("page redirect: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp = login(t, ts, idp, c, "/requests/new")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/requests/new" {
		t.Fatalf("callback: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = c.Get(ts.URL + "/api/v1/me")
	var me map[string]any
	json.NewDecoder(resp.Body).Decode(&me)
	if resp.StatusCode != http.StatusOK || me["email"] != "a.van.der.merwe@corp.io" || me["team"] != "pay" {
		t.Fatalf("me: %d %v", resp.StatusCode, me)
	}

	// The page embeds the CSRF token; JSON writes with the cookie need it.
	resp, _ = c.Get(ts.URL + "/requests/new")
	page, _ := io.ReadAll(resp.Body)
	m := regexp.MustCompile(`name="csrf-token" content="([^"]+)"`).FindSubmatch(page)
	if m == nil {
		t.Fatal("no csrf meta tag")
	}
	spec, _ := json.Marshal(testutil.DevSpec())
	post := func(token string) int {
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/requests/preview", bytes.NewReader(spec))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("X-CSRF-Token", token)
		}
		r, _ := c.Do(req)
		return r.StatusCode
	}
	if code := post(""); code != http.StatusForbidden {
		t.Fatalf("cookie POST without CSRF: %d", code)
	}
	if code := post("forged"); code != http.StatusForbidden {
		t.Fatalf("cookie POST with wrong CSRF: %d", code)
	}
	if code := post(string(m[1])); code != http.StatusOK {
		t.Fatalf("cookie POST with CSRF: %d", code)
	}

	// Logout ends the session on the server: a copy of the cookie taken
	// before logout no longer works.
	{
		u, _ := url.Parse(ts.URL)
		var stolen *http.Cookie
		for _, ck := range c.Jar.Cookies(u) {
			if strings.Contains(ck.Name, "forge_session") {
				stolen = ck
			}
		}
		form := url.Values{"csrf_token": {string(m[1])}}
		req, _ := http.NewRequest("POST", ts.URL+"/auth/logout", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if r, err := c.Do(req); err != nil || r.StatusCode >= 400 {
			t.Fatalf("logout: %v %v", r, err)
		}
		replay, _ := http.NewRequest("GET", ts.URL+"/api/v1/me", nil)
		replay.AddCookie(stolen)
		if r, _ := ts.Client().Do(replay); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("session cookie still valid after logout: %d", r.StatusCode)
		}
		login(t, ts, idp, c, "/") // sign back in for the checks below
	}

	// Tampered session cookie is rejected.
	u, _ := url.Parse(ts.URL)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == "__Host-forge_session" {
			payload, sig, _ := strings.Cut(ck.Value, ".")
			b, _ := base64.RawURLEncoding.DecodeString(payload)
			b = bytes.Replace(b, []byte("forge-team-pay"), []byte("forge-secops\u0000"), 1)
			forged := &http.Cookie{Name: ck.Name, Value: base64.RawURLEncoding.EncodeToString(b) + "." + sig, Path: "/", Secure: true}
			c.Jar.SetCookies(u, []*http.Cookie{forged})
		}
	}
	if resp, _ := c.Get(ts.URL + "/api/v1/me"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered session accepted: %d", resp.StatusCode)
	}
}

func TestLoginRejectsBadStateAndOpenRedirect(t *testing.T) {
	ts, idp, c := oidcServer(t)
	resp := login(t, ts, idp, c, "//evil.example/phish")
	if resp.Header.Get("Location") != "/" {
		t.Fatalf("open redirect: %s", resp.Header.Get("Location"))
	}

	c.Get(ts.URL + "/auth/login")
	resp, _ = c.Get(ts.URL + "/auth/callback?code=x&state=wrong")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("state mismatch accepted: %d", resp.StatusCode)
	}
	resp, _ = c.Get(ts.URL + "/auth/callback?code=x&state=y") // login cookie already consumed
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed callback accepted: %d", resp.StatusCode)
	}
}

func TestBearerTokens(t *testing.T) {
	ts, idp, c := oidcServer(t)
	me := func(tok string) int {
		req, _ := http.NewRequest("GET", ts.URL+"/api/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		r, _ := c.Do(req)
		return r.StatusCode
	}
	cases := []struct {
		name  string
		extra map[string]any
		want  int
	}{
		{"cli audience", map[string]any{"aud": "forgectl"}, http.StatusOK},
		{"web audience", nil, http.StatusOK},
		{"other audience", map[string]any{"aud": "some-other-app"}, http.StatusUnauthorized},
		{"expired", map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}, http.StatusUnauthorized},
		{"wrong issuer", map[string]any{"iss": "https://evil.example"}, http.StatusUnauthorized},
		{"unverified email", map[string]any{"email_verified": false}, http.StatusUnauthorized},
		{"email outside allowed domains", map[string]any{"email": "a.van.der.merwe@partner.example"}, http.StatusUnauthorized},
		{"look-alike domain", map[string]any{"email": "a@evilcorp.io"}, http.StatusUnauthorized},
		{"no forge groups", map[string]any{"groups": []string{"staff"}}, http.StatusForbidden},
	}
	for _, tc := range cases {
		if got := me(idp.token(t, tc.extra)); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
	// Bearer requests need no CSRF token (not cookie-based).
	spec, _ := json.Marshal(testutil.DevSpec())
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/requests/preview", bytes.NewReader(spec))
	req.Header.Set("Authorization", "Bearer "+idp.token(t, map[string]any{"aud": "forgectl"}))
	req.Header.Set("Content-Type", "application/json")
	if r, _ := c.Do(req); r.StatusCode != http.StatusOK {
		t.Fatalf("bearer POST: %d", r.StatusCode)
	}
}

func TestGroupMapping(t *testing.T) {
	var id api.Identity
	err := api.GroupMapping{Prefix: "forge-"}.Apply(&id, []string{"forge-team-pay", "forge-team-data", "forge-approver-pay", "x-forge-secops"})
	if err != nil || id.Team != "data" || !id.CanApprove("pay") || id.CanApprove("data") || id.Has(api.RoleSecOps) {
		t.Fatalf("mapping: %+v %v", id, err)
	}
	var none api.Identity
	if err := (api.GroupMapping{}).Apply(&none, []string{"forge-team-"}); err == nil {
		t.Fatal("empty team name entitled the user")
	}
}

func TestSafeNextBlocksOpenRedirects(t *testing.T) {
	bad := []string{"", "//evil.example", `/\evil.example`, `\\evil.example`, "/\t/evil.example", "/\n/evil.example",
		"/\r/evil.example", "https://evil.example/x", "javascript:alert(1)", "evil.example", "/%2F%2Fevil.example\t",
		"///evil.example", "/x\x7f", "/%2F%2Fevil.example"} // encoded slashes: rejected too, to be safe
	for _, n := range bad {
		if got := api.SafeNext(n); got != "/" {
			t.Errorf("SafeNext(%q) = %q, want /", n, got)
		}
	}
	good := map[string]string{"/requests/new": "/requests/new", "/requests?active=true": "/requests?active=true",
		"/fleet#top": "/fleet", "/requests/req-1%20x": "/requests/req-1%20x"}
	for in, want := range good {
		if got := api.SafeNext(in); got != want {
			t.Errorf("SafeNext(%q) = %q, want %q", in, got, want)
		}
	}
}
