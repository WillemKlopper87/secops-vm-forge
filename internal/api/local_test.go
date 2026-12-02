package api_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"html"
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

	"github.com/WillemKlopper87/secops-vm-forge/internal/api"
	"github.com/WillemKlopper87/secops-vm-forge/internal/artifacts"
	"github.com/WillemKlopper87/secops-vm-forge/internal/policy"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type localEnv struct {
	ts    *httptest.Server
	st    *store.Memory
	clock *clock
}

const (
	adminEmail = "admin@corp.io"
	adminPW    = "correct horse battery staple"
	userEmail  = "dev@corp.io"
	userPW     = "a long enough passphrase"
)

func localServer(t *testing.T) localEnv {
	t.Helper()
	pol, _ := policy.New(context.Background())
	e := localEnv{st: store.NewMemory(), clock: &clock{t: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)}}
	auth, err := api.NewLocal(api.LocalConfig{Store: e.st, SessionKey: bytes.Repeat([]byte{9}, 32), EmailDomains: []string{"corp.io"}})
	if err != nil {
		t.Fatal(err)
	}
	auth.Now = e.clock.now
	s := &api.Server{
		Catalog: testutil.Catalog(t), Images: testutil.Images(t), Policy: pol,
		Store: e.st, Workflows: &fakeWF{states: map[string]workflow.State{}}, Artifacts: artifacts.Dir{Root: t.TempDir()},
		Auth: auth, CallbackKey: key, Quota: func(string) policy.Quota { return policy.Quota{MaxVMs: 3, MaxVCPU: 16} },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	e.ts = httptest.NewUnstartedServer(s.Handler())
	e.ts.StartTLS()
	t.Cleanup(e.ts.Close)

	hash, err := api.HashPassword(adminPW)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.CreateUser(context.Background(), store.User{Email: adminEmail, Name: "Admin", Status: store.UserActive,
		Source: "local", Roles: []string{api.RoleAdmin}, PasswordHash: hash, CreatedAt: e.clock.now()}); err != nil {
		t.Fatal(err)
	}
	return e
}

// browser is one person's browser: its own cookie jar, no redirects followed.
func (e localEnv) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Transport: e.ts.Client().Transport, Jar: jar, // ts.Client() is shared: copy
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (e localEnv) post(t *testing.T, c *http.Client, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.ts.URL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return e.send(t, c, req)
}

func (e localEnv) get(t *testing.T, c *http.Client, path string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+path, nil)
	return e.send(t, c, req)
}

func (e localEnv) send(t *testing.T, c *http.Client, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

var csrfRe = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)

func (e localEnv) csrf(t *testing.T, c *http.Client) string {
	t.Helper()
	_, body := e.get(t, c, "/requests")
	m := csrfRe.FindStringSubmatch(body)
	if m == nil || m[1] == "" {
		t.Fatalf("no CSRF token on /requests:\n%s", body)
	}
	return html.UnescapeString(m[1])
}

var secretRe = regexp.MustCompile(`aria-label="Setup key">([A-Z2-7 ]+)<`)

func totp(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(secret, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}

func wantStatus(t *testing.T, what string, resp *http.Response, code int, body string) {
	t.Helper()
	if resp.StatusCode != code {
		t.Fatalf("%s: HTTP %d, want %d\n%s", what, resp.StatusCode, code, body)
	}
}

// adminLogin signs the admin in, enrolling TOTP on first use; returns the secret.
func (e localEnv) adminLogin(t *testing.T, c *http.Client, secret string) string {
	t.Helper()
	resp, body := e.post(t, c, "/auth/login", url.Values{"email": {adminEmail}, "password": {adminPW}, "next": {"/admin/users"}})
	wantStatus(t, "admin password", resp, http.StatusSeeOther, body)
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/auth/mfa") {
		t.Fatalf("admin not sent to MFA: %s", loc)
	}
	// Before the second factor, Forge pages are closed.
	if resp, _ := e.get(t, c, "/requests"); resp.StatusCode != http.StatusFound {
		t.Fatalf("mfa-stage session reached a page: %d", resp.StatusCode)
	}
	resp, body = e.get(t, c, "/auth/mfa?next=%2Fadmin%2Fusers")
	wantStatus(t, "mfa page", resp, http.StatusOK, body)
	if secret == "" {
		m := secretRe.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no setup key on enrolment page:\n%s", body)
		}
		secret = m[1]
	} else if strings.Contains(body, "Setup key") {
		t.Fatal("enrolled user shown a setup key again")
	}
	resp, body = e.post(t, c, "/auth/mfa", url.Values{"code": {totp(t, secret, e.clock.now())}, "next": {"/admin/users"}})
	wantStatus(t, "mfa code", resp, http.StatusSeeOther, body)
	if loc := resp.Header.Get("Location"); loc != "/admin/users" {
		t.Fatalf("after MFA redirected to %q", loc)
	}
	return secret
}

func TestLocalAccountsLifecycle(t *testing.T) {
	e := localServer(t)

	// Registration: work domain only; a duplicate gets the same answer.
	anonC := e.browser()
	resp, body := e.post(t, anonC, "/auth/register", url.Values{"name": {"Dev"}, "email": {"dev@gmail.com"},
		"password": {userPW}, "password2": {userPW}})
	wantStatus(t, "foreign domain", resp, http.StatusBadRequest, body)
	resp, body = e.post(t, anonC, "/auth/register", url.Values{"name": {"Dev"}, "email": {userEmail},
		"password": {"short"}, "password2": {"short"}})
	wantStatus(t, "short password", resp, http.StatusBadRequest, body)
	for range 2 {
		resp, body = e.post(t, anonC, "/auth/register", url.Values{"name": {"Dev <b>"}, "email": {"Dev@Corp.io"},
			"password": {userPW}, "password2": {userPW}})
		wantStatus(t, "register", resp, http.StatusOK, body)
		if !strings.Contains(body, "Registration received") {
			t.Fatalf("register: %s", body)
		}
	}

	// Pending: the right password learns the state, a wrong one does not.
	userC := e.browser()
	resp, body = e.post(t, userC, "/auth/login", url.Values{"email": {userEmail}, "password": {"wrong password!"}})
	wantStatus(t, "wrong password", resp, http.StatusUnauthorized, body)
	if strings.Contains(body, "waiting") {
		t.Fatal("wrong password revealed the account state")
	}
	resp, body = e.post(t, userC, "/auth/login", url.Values{"email": {userEmail}, "password": {userPW}})
	wantStatus(t, "pending login", resp, http.StatusUnauthorized, body)
	if !strings.Contains(body, "waiting for an administrator") {
		t.Fatalf("pending login: %s", body)
	}

	// Admin: password, then TOTP enrolment.
	adminC := e.browser()
	secret := e.adminLogin(t, adminC, "")
	resp, body = e.get(t, adminC, "/admin/users")
	wantStatus(t, "users page", resp, http.StatusOK, body)
	if !strings.Contains(body, userEmail) || !strings.Contains(body, "Dev &lt;b&gt;") {
		t.Fatalf("users page lacks the registration (escaped):\n%s", body)
	}

	// Approve: CSRF required; requester needs a team.
	approve := url.Values{"action": {"approve"}, "roles": {"requester"}, "teams": {"pay"}}
	resp, body = e.post(t, adminC, "/admin/users/"+userEmail, approve)
	wantStatus(t, "approve without CSRF", resp, http.StatusForbidden, body)
	tok := e.csrf(t, adminC)
	approve.Set("csrf_token", tok)
	approve.Set("teams", "")
	resp, body = e.post(t, adminC, "/admin/users/"+userEmail, approve)
	wantStatus(t, "approve without team", resp, http.StatusBadRequest, body)
	approve.Set("teams", "pay")
	resp, body = e.post(t, adminC, "/admin/users/"+userEmail, approve)
	wantStatus(t, "approve", resp, http.StatusSeeOther, body)

	// Admin cannot drop their own admin role or disable themselves.
	resp, body = e.post(t, adminC, "/admin/users/"+adminEmail, url.Values{"csrf_token": {tok}, "action": {"save"}, "roles": {"requester"}, "teams": {"pay"}})
	wantStatus(t, "self demote", resp, http.StatusBadRequest, body)
	resp, body = e.post(t, adminC, "/admin/users/"+adminEmail, url.Values{"csrf_token": {tok}, "action": {"disable"}})
	wantStatus(t, "self disable", resp, http.StatusBadRequest, body)

	// The requester signs in without MFA and reaches Forge, but not admin pages.
	resp, body = e.post(t, userC, "/auth/login", url.Values{"email": {userEmail}, "password": {userPW}, "next": {"/requests"}})
	wantStatus(t, "user login", resp, http.StatusSeeOther, body)
	resp, body = e.get(t, userC, "/requests")
	wantStatus(t, "user requests", resp, http.StatusOK, body)
	resp, body = e.get(t, userC, "/admin/users")
	wantStatus(t, "user on admin page", resp, http.StatusForbidden, body)

	// Personal API token: shown once, works as a bearer, cannot manage accounts.
	userTok := e.csrf(t, userC)
	resp, body = e.post(t, userC, "/account/tokens", url.Values{"csrf_token": {userTok}, "name": {"laptop"}, "days": {"30"}})
	wantStatus(t, "create token", resp, http.StatusOK, body)
	pat := regexp.MustCompile(`forge_pat_[A-Za-z0-9_-]{43}`).FindString(body)
	if pat == "" {
		t.Fatalf("no token shown:\n%s", body)
	}
	api := func(bearer, path string) int {
		req, _ := http.NewRequest(http.MethodGet, e.ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, _ := e.send(t, &http.Client{Transport: e.ts.Client().Transport}, req)
		return resp.StatusCode
	}
	if c := api(pat, "/api/v1/me"); c != http.StatusOK {
		t.Fatalf("token on API: %d", c)
	}
	if c := api(pat+"x", "/api/v1/me"); c != http.StatusUnauthorized {
		t.Fatalf("wrong token on API: %d", c)
	}
	if c := api(pat, "/account"); c != http.StatusForbidden {
		t.Fatalf("token on /account: %d", c)
	}
	if _, body := e.get(t, userC, "/account"); strings.Contains(body, pat) {
		t.Fatal("token shown a second time")
	}

	// Disabling signs the user out and stops their token.
	resp, body = e.post(t, adminC, "/admin/users/"+userEmail, url.Values{"csrf_token": {tok}, "action": {"disable"}})
	wantStatus(t, "disable", resp, http.StatusSeeOther, body)
	if resp, _ := e.get(t, userC, "/requests"); resp.StatusCode != http.StatusFound {
		t.Fatalf("disabled user's session still works: %d", resp.StatusCode)
	}
	if c := api(pat, "/api/v1/me"); c != http.StatusUnauthorized {
		t.Fatalf("disabled user's token: %d", c)
	}
	resp, body = e.post(t, adminC, "/admin/users/"+userEmail, url.Values{"csrf_token": {tok}, "action": {"enable"}})
	wantStatus(t, "enable", resp, http.StatusSeeOther, body)
	if c := api(pat, "/api/v1/me"); c != http.StatusUnauthorized {
		t.Fatalf("token revived by enable: %d", c)
	}

	// A TOTP code works once: sign out and reuse it in the same 30 s.
	resp, body = e.post(t, adminC, "/auth/logout", url.Values{"csrf_token": {tok}})
	wantStatus(t, "logout", resp, http.StatusSeeOther, body)
	resp, body = e.post(t, adminC, "/auth/login", url.Values{"email": {adminEmail}, "password": {adminPW}})
	wantStatus(t, "admin password again", resp, http.StatusSeeOther, body)
	resp, body = e.post(t, adminC, "/auth/mfa", url.Values{"code": {totp(t, secret, e.clock.now())}})
	wantStatus(t, "replayed code", resp, http.StatusUnauthorized, body)
	e.clock.add(30 * time.Second)
	e.adminLogin(t, adminC, secret)

	// Idle sessions end.
	e.clock.add(31 * time.Minute)
	if resp, _ := e.get(t, adminC, "/admin/users"); resp.StatusCode != http.StatusFound {
		t.Fatalf("idle session still works: %d", resp.StatusCode)
	}
}

func TestLocalLoginLockoutAndCrossSite(t *testing.T) {
	e := localServer(t)
	c := e.browser()
	for range 5 {
		resp, body := e.post(t, c, "/auth/login", url.Values{"email": {adminEmail}, "password": {"not the password"}})
		wantStatus(t, "bad password", resp, http.StatusUnauthorized, body)
	}
	resp, body := e.post(t, c, "/auth/login", url.Values{"email": {adminEmail}, "password": {adminPW}})
	wantStatus(t, "locked", resp, http.StatusUnauthorized, body)
	e.clock.add(16 * time.Minute)
	resp, body = e.post(t, c, "/auth/login", url.Values{"email": {adminEmail}, "password": {adminPW}})
	wantStatus(t, "after lockout", resp, http.StatusSeeOther, body)

	// Unknown accounts get the same answer as wrong passwords.
	resp, body = e.post(t, c, "/auth/login", url.Values{"email": {"nobody@corp.io"}, "password": {"whatever whatever"}})
	wantStatus(t, "unknown user", resp, http.StatusUnauthorized, body)

	// Login CSRF: a form posted from another site is refused.
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/auth/login",
		strings.NewReader(url.Values{"email": {adminEmail}, "password": {adminPW}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, body = e.send(t, c, req)
	wantStatus(t, "cross-site login", resp, http.StatusForbidden, body)

	// Open redirect: next must stay on Forge.
	resp, body = e.post(t, c, "/auth/login", url.Values{"email": {adminEmail}, "password": {adminPW}, "next": {"//evil.example/"}})
	wantStatus(t, "login with bad next", resp, http.StatusSeeOther, body)
	if loc := resp.Header.Get("Location"); strings.Contains(loc, "evil") {
		t.Fatalf("open redirect: %s", loc)
	}
}

func TestPasswordChangeRevokesAndIsLimited(t *testing.T) {
	e := localServer(t)
	hash, _ := api.HashPassword(userPW)
	if err := e.st.CreateUser(context.Background(), store.User{Email: userEmail, Name: "Dev", Status: store.UserActive,
		Source: "local", Roles: []string{"requester"}, Teams: []string{"pay"}, PasswordHash: hash, CreatedAt: e.clock.now()}); err != nil {
		t.Fatal(err)
	}
	login := func(c *http.Client) {
		resp, body := e.post(t, c, "/auth/login", url.Values{"email": {userEmail}, "password": {userPW}})
		wantStatus(t, "login", resp, http.StatusSeeOther, body)
	}
	a, b := e.browser(), e.browser()
	login(a)
	login(b)
	tok := e.csrf(t, a)
	resp, body := e.post(t, a, "/account/tokens", url.Values{"csrf_token": {tok}, "name": {"ci"}, "days": {"7"}})
	wantStatus(t, "create token", resp, http.StatusOK, body)
	pat := regexp.MustCompile(`forge_pat_[A-Za-z0-9_-]{43}`).FindString(body)

	const newPW = "another long passphrase"
	change := url.Values{"csrf_token": {tok}, "current": {"wrong wrong wrong"}, "password": {newPW}, "password2": {newPW}}
	for range 5 {
		resp, body = e.post(t, a, "/account/password", change)
		wantStatus(t, "wrong current password", resp, http.StatusBadRequest, body)
	}
	change.Set("current", userPW) // right, but the account is now locked
	resp, body = e.post(t, a, "/account/password", change)
	wantStatus(t, "locked password change", resp, http.StatusBadRequest, body)
	e.clock.add(16 * time.Minute)
	login(a) // the old session idled out; sign in again
	tok = e.csrf(t, a)
	change.Set("csrf_token", tok)
	resp, body = e.post(t, a, "/account/password", change)
	wantStatus(t, "password change", resp, http.StatusSeeOther, body)

	if resp, body := e.get(t, a, "/requests"); resp.StatusCode != http.StatusOK {
		t.Fatalf("changing browser signed out: %d %s", resp.StatusCode, body)
	}
	if resp, _ := e.get(t, b, "/requests"); resp.StatusCode != http.StatusFound {
		t.Fatalf("other browser still signed in: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+pat)
	if resp, _ := e.send(t, &http.Client{Transport: e.ts.Client().Transport}, req); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token survived password change: %d", resp.StatusCode)
	}
}

// Someone with the password cannot keep guessing TOTP codes by signing in
// again: password and code attempts share the limit until sign-in completes.
func TestMFAGuessesLimitedAcrossLogins(t *testing.T) {
	e := localServer(t)
	c := e.browser()
	secret := e.adminLogin(t, c, "")
	e.clock.add(30 * time.Second)
	c = e.browser()
	for i := range 3 {
		resp, body := e.post(t, c, "/auth/login", url.Values{"email": {adminEmail}, "password": {adminPW}})
		if i == 2 { // attempts 5 and 6: the lock is already set
			wantStatus(t, "password after code guesses", resp, http.StatusSeeOther, body)
			resp, body = e.post(t, c, "/auth/mfa", url.Values{"code": {totp(t, secret, e.clock.now())}})
			wantStatus(t, "right code while locked", resp, http.StatusUnauthorized, body)
			return
		}
		wantStatus(t, "password", resp, http.StatusSeeOther, body)
		resp, body = e.post(t, c, "/auth/mfa", url.Values{"code": {"000000"}})
		wantStatus(t, "wrong code", resp, http.StatusUnauthorized, body)
	}
}
