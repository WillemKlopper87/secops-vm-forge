package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCConfig configures browser login (authorization code + PKCE) and bearer
// ID-token auth for forgectl (device flow, public client).
type OIDCConfig struct {
	Issuer          string
	WebClientID     string
	WebClientSecret string
	CLIClientID     string        // optional: also accept ID tokens issued to forgectl
	PublicURL       string        // https://forge.internal.corp
	SessionKey      []byte        // >= 32 bytes; signs session and login cookies
	SessionTTL      time.Duration // default 1h: group changes in the IdP apply within it
	EmailClaim      string        // default "email"
	// EmailDomains are the domains whose addresses may sign in (required).
	// Identities are keyed on email, so an address the IdP did not verify
	// for our tenant must never be accepted.
	EmailDomains []string
	GroupsClaim  string // default "groups"
	Groups       GroupMapping
}

type OIDCAuth struct {
	cfg      OIDCConfig
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
	Now      func() time.Time

	// revoked holds session IDs ended by logout until they would expire.
	// In memory: enough for one forge-api instance (the pilot); several
	// instances would need it in the shared store.
	revokedMu sync.Mutex
	revoked   map[string]int64
}

const (
	sessionCookie = "__Host-forge_session"
	loginCookie   = "__Host-forge_login"
)

func NewOIDC(ctx context.Context, cfg OIDCConfig) (*OIDCAuth, error) {
	if len(cfg.SessionKey) < 32 {
		return nil, errors.New("oidc: session key must be at least 32 bytes")
	}
	if u, err := url.Parse(cfg.PublicURL); err != nil || u.Scheme != "https" {
		if !(err == nil && u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")) {
			return nil, errors.New("oidc: PublicURL must be https (http only for localhost)")
		}
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = time.Hour
	}
	if len(cfg.EmailDomains) == 0 {
		return nil, errors.New("oidc: set the email domains allowed to sign in")
	}
	for i, d := range cfg.EmailDomains {
		cfg.EmailDomains[i] = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
	}
	if cfg.EmailClaim == "" {
		cfg.EmailClaim = "email"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	return &OIDCAuth{
		cfg: cfg,
		// Audience is checked by hand so tokens for the web and CLI clients both work.
		verifier: provider.Verifier(&oidc.Config{SkipClientIDCheck: true}),
		oauth: oauth2.Config{
			ClientID:     cfg.WebClientID,
			ClientSecret: cfg.WebClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  strings.TrimRight(cfg.PublicURL, "/") + "/auth/callback",
			Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
		},
		Now: time.Now,
	}, nil
}

// ---- signed cookies ---------------------------------------------------------

func (a *OIDCAuth) sign(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(b)
	m := hmac.New(sha256.New, a.cfg.SessionKey)
	m.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil)), nil
}

func (a *OIDCAuth) verify(value string, v any) error {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok {
		return ErrUnauthenticated
	}
	m := hmac.New(sha256.New, a.cfg.SessionKey)
	m.Write([]byte(payload))
	want := m.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, want) {
		return ErrUnauthenticated
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return ErrUnauthenticated
	}
	return json.Unmarshal(b, v)
}

func setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(maxAge.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

type session struct {
	SID    string   `json:"sid"`
	Email  string   `json:"email"`
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
	Exp    int64    `json:"exp"`
}

type loginState struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Next     string `json:"next"`
	Exp      int64  `json:"exp"`
}

func randToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---- Authenticator ------------------------------------------------------------

func (a *OIDCAuth) Identify(r *http.Request) (Identity, error) {
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return a.fromBearer(r.Context(), tok)
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return Identity{}, ErrUnauthenticated
	}
	var s session
	if err := a.verify(c.Value, &s); err != nil || a.Now().Unix() > s.Exp || a.isRevoked(s.SID) {
		return Identity{}, ErrUnauthenticated
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		sent := r.Header.Get("X-CSRF-Token")
		if sent == "" {
			sent = r.PostFormValue("csrf_token")
		}
		if subtle.ConstantTimeCompare([]byte(sent), []byte(a.csrfFor(s.SID))) != 1 {
			return Identity{}, ErrCSRF
		}
	}
	id := Identity{Email: s.Email, Name: s.Name, Via: "session"}
	return id, a.cfg.Groups.Apply(&id, s.Groups)
}

func (a *OIDCAuth) csrfFor(sid string) string { return csrfMAC(a.cfg.SessionKey, sid) }

// csrfMAC derives a session's CSRF token: HMAC-SHA256(key, "csrf|"+sid).
func csrfMAC(key []byte, sid string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("csrf|" + sid))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *OIDCAuth) CSRFToken(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	var s session
	if a.verify(c.Value, &s) != nil {
		return ""
	}
	return a.csrfFor(s.SID)
}

type idClaims struct {
	email, name string
	groups      []string
}

func (a *OIDCAuth) claims(tok *oidc.IDToken) (idClaims, error) {
	var raw map[string]any
	if err := tok.Claims(&raw); err != nil {
		return idClaims{}, err
	}
	var c idClaims
	c.email, _ = raw[a.cfg.EmailClaim].(string)
	c.name, _ = raw["name"].(string)
	if v, ok := raw["email_verified"].(bool); ok && !v {
		return c, errors.New("oidc: email not verified")
	}
	if gs, ok := raw[a.cfg.GroupsClaim].([]any); ok {
		for _, g := range gs {
			if s, ok := g.(string); ok {
				c.groups = append(c.groups, s)
			}
		}
	}
	if c.email == "" {
		return c, fmt.Errorf("oidc: token has no %q claim", a.cfg.EmailClaim)
	}
	c.email = strings.ToLower(c.email)
	_, domain, _ := strings.Cut(c.email, "@")
	if !slices.Contains(a.cfg.EmailDomains, domain) {
		return c, fmt.Errorf("oidc: %s is not an allowed sign-in domain", domain)
	}
	return c, nil
}

func (a *OIDCAuth) isRevoked(sid string) bool {
	a.revokedMu.Lock()
	defer a.revokedMu.Unlock()
	_, ok := a.revoked[sid]
	return ok
}

func (a *OIDCAuth) revoke(sid string, exp int64) {
	a.revokedMu.Lock()
	defer a.revokedMu.Unlock()
	if a.revoked == nil {
		a.revoked = map[string]int64{}
	}
	now := a.Now().Unix()
	for k, e := range a.revoked {
		if e < now {
			delete(a.revoked, k)
		}
	}
	a.revoked[sid] = exp
}

func (a *OIDCAuth) audienceOK(tok *oidc.IDToken) bool {
	for _, aud := range tok.Audience {
		if aud == a.cfg.WebClientID || (a.cfg.CLIClientID != "" && aud == a.cfg.CLIClientID) {
			return true
		}
	}
	return false
}

func (a *OIDCAuth) fromBearer(ctx context.Context, raw string) (Identity, error) {
	tok, err := a.verifier.Verify(ctx, raw)
	if err != nil || !a.audienceOK(tok) {
		return Identity{}, ErrUnauthenticated
	}
	c, err := a.claims(tok)
	if err != nil {
		return Identity{}, ErrUnauthenticated
	}
	id := Identity{Email: c.email, Name: c.name, Via: "bearer"}
	return id, a.cfg.Groups.Apply(&id, c.groups)
}

// ---- browser login ------------------------------------------------------------

// SafeNext only allows local absolute paths (no open redirects). Browsers
// strip tabs/newlines and treat backslashes as slashes, so "/\t/evil.com" or
// "/\\evil.com" would become "//evil.com": reject control characters and
// backslashes outright, require a parse with no scheme or host and a path
// starting with exactly one "/", and redirect to the re-serialised URI.
func SafeNext(n string) string {
	if n == "" || strings.ContainsAny(n, "\\") || strings.IndexFunc(n, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "/"
	}
	u, err := url.Parse(n)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" ||
		!strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	out := u.EscapedPath()
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	if strings.HasPrefix(out, "//") || !strings.HasPrefix(out, "/") {
		return "/"
	}
	return out
}

func (a *OIDCAuth) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("GET /auth/callback", a.callback)
	mux.HandleFunc("POST /auth/logout", a.logout)
}

func (a *OIDCAuth) login(w http.ResponseWriter, r *http.Request) {
	ls := loginState{
		State: randToken(), Nonce: randToken(), Verifier: oauth2.GenerateVerifier(),
		Next: SafeNext(r.URL.Query().Get("next")), Exp: a.Now().Add(10 * time.Minute).Unix(),
	}
	v, err := a.sign(ls)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	setCookie(w, loginCookie, v, 10*time.Minute)
	http.Redirect(w, r, a.oauth.AuthCodeURL(ls.State, oidc.Nonce(ls.Nonce), oauth2.S256ChallengeOption(ls.Verifier)), http.StatusFound)
}

func (a *OIDCAuth) callback(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string) { http.Error(w, "login failed: "+msg, http.StatusUnauthorized) }
	c, err := r.Cookie(loginCookie)
	if err != nil {
		fail("no login in progress")
		return
	}
	setCookie(w, loginCookie, "", -1)
	var ls loginState
	if a.verify(c.Value, &ls) != nil || a.Now().Unix() > ls.Exp {
		fail("login expired")
		return
	}
	q := r.URL.Query()
	if q.Get("error") != "" {
		fail(q.Get("error"))
		return
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(ls.State)) != 1 {
		fail("state mismatch")
		return
	}
	tok, err := a.oauth.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(ls.Verifier))
	if err != nil {
		fail("code exchange")
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := a.verifier.Verify(r.Context(), rawID)
	if err != nil || !slices.Contains(idt.Audience, a.cfg.WebClientID) || idt.Nonce != ls.Nonce {
		fail("invalid id token")
		return
	}
	cl, err := a.claims(idt)
	if err != nil {
		fail(err.Error())
		return
	}
	probe := Identity{}
	if err := a.cfg.Groups.Apply(&probe, cl.groups); err != nil {
		http.Error(w, "Your account is not in any Forge group. Ask your team lead for access.", http.StatusForbidden)
		return
	}
	// Keep only Forge groups: users in hundreds of IdP groups would overflow the cookie.
	prefix := a.cfg.Groups.Prefix
	if prefix == "" {
		prefix = "forge-"
	}
	var forgeGroups []string
	for _, g := range cl.groups {
		if strings.HasPrefix(g, prefix) {
			forgeGroups = append(forgeGroups, g)
		}
	}
	s := session{SID: randToken(), Email: cl.email, Name: cl.name, Groups: forgeGroups, Exp: a.Now().Add(a.cfg.SessionTTL).Unix()}
	v, err := a.sign(s)
	if err != nil {
		fail("session")
		return
	}
	setCookie(w, sessionCookie, v, a.cfg.SessionTTL)
	http.Redirect(w, r, ls.Next, http.StatusFound)
}

func (a *OIDCAuth) logout(w http.ResponseWriter, r *http.Request) {
	if _, err := a.Identify(r); errors.Is(err, ErrCSRF) {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	// End the session on the server too, so a copied cookie stops working.
	if c, err := r.Cookie(sessionCookie); err == nil {
		var s session
		if a.verify(c.Value, &s) == nil {
			a.revoke(s.SID, s.Exp)
		}
	}
	setCookie(w, sessionCookie, "", -1)
	http.Redirect(w, r, "/", http.StatusFound)
}
