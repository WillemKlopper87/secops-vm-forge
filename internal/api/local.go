package api

// Local accounts: Forge's own sign-in (email + password, plus a TOTP second
// factor for privileged roles), self-registration with admin approval,
// server-side sessions and personal API tokens.
//
// Built to share its user table with SSO later: OIDC logins will create or
// match a users row (source "oidc"), start the same server-side session and
// keep the same approval, disable and token rules.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

// RoleAdmin manages user accounts (approve, roles, disable, reset MFA).
const RoleAdmin = "admin"

// AssignableRoles are the roles an admin can grant.
var AssignableRoles = []string{RoleRequester, RoleApprover, RoleSecOps, RoleCatalog, RoleAdmin}

// mfaRoles need a second factor: they approve, release quarantine or
// manage users.
var mfaRoles = []string{RoleApprover, RoleSecOps, RoleAdmin}

// RequiresMFA reports whether an account with these roles must use TOTP.
func RequiresMFA(roles []string) bool {
	return slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(mfaRoles, r) })
}

const (
	maxFailedLogins  = 5
	lockoutDuration  = 15 * time.Minute
	mfaStageTTL      = 10 * time.Minute
	touchEvery       = time.Minute
	tokenPrefix      = "forge_pat_"
	maxTokenDays     = 90
	defaultTokenDays = 30
)

var (
	emailRe = regexp.MustCompile(`^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,63}$`)
	teamRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
)

// AccountStore is what local accounts need from the store.
type AccountStore interface {
	store.UserStore
	Audit(ctx context.Context, e store.AuditEvent) error
}

type LocalConfig struct {
	Store        AccountStore
	SessionKey   []byte        // >= 32 bytes: CSRF tokens and TOTP secret sealing
	EmailDomains []string      // who may register (required)
	SessionTTL   time.Duration // absolute session lifetime; default 8h
	IdleTimeout  time.Duration // default 30m
	Issuer       string        // name shown in authenticator apps; default "SecOps VM Forge"
}

type LocalAuth struct {
	cfg LocalConfig
	Now func() time.Time
}

func NewLocal(cfg LocalConfig) (*LocalAuth, error) {
	if len(cfg.SessionKey) < 32 {
		return nil, errors.New("local auth: session key must be at least 32 bytes")
	}
	if len(cfg.EmailDomains) == 0 || slices.Contains(cfg.EmailDomains, "") {
		return nil, errors.New("local auth: at least one email domain is required (FORGE_EMAIL_DOMAINS)")
	}
	for i, d := range cfg.EmailDomains {
		cfg.EmailDomains[i] = strings.ToLower(strings.TrimSpace(d))
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 8 * time.Hour
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 30 * time.Minute
	}
	if cfg.Issuer == "" {
		cfg.Issuer = "SecOps VM Forge"
	}
	return &LocalAuth{cfg: cfg, Now: func() time.Time { return time.Now().UTC() }}, nil
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func randSecret(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// NormalizeEmail lower-cases and trims an address.
func NormalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

func (a *LocalAuth) domainAllowed(email string) bool {
	_, dom, ok := strings.Cut(email, "@")
	return ok && slices.Contains(a.cfg.EmailDomains, dom)
}

// IdentityFor maps a user to a Forge identity.
func IdentityFor(u store.User, via string) Identity {
	id := Identity{Email: u.Email, Name: u.Name, Via: via, Roles: slices.Clone(u.Roles),
		Teams: slices.Clone(u.Teams), ApproverFor: slices.Clone(u.ApproverFor)}
	slices.Sort(id.Teams)
	if len(id.Teams) > 0 {
		id.Team = id.Teams[0]
	}
	return id
}

// usable reports whether an account may act now.
func usable(u store.User) bool {
	return u.Status == store.UserActive && len(u.Roles) > 0 && (!RequiresMFA(u.Roles) || u.TOTPEnabled)
}

// ---- Authenticator ------------------------------------------------------------

func (a *LocalAuth) Identify(r *http.Request) (Identity, error) {
	if raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return a.fromToken(r.Context(), raw)
	}
	s, u, err := a.session(r, store.StageFull)
	if err != nil {
		return Identity{}, err
	}
	if !safeMethod(r.Method) {
		sent := r.Header.Get("X-CSRF-Token")
		if sent == "" {
			sent = r.PostFormValue("csrf_token")
		}
		if subtle.ConstantTimeCompare([]byte(sent), []byte(a.csrfFor(s.IDSHA256))) != 1 {
			return Identity{}, ErrCSRF
		}
	}
	if !usable(u) {
		if u.Status == store.UserActive && len(u.Roles) == 0 {
			return Identity{}, ErrNotEntitled
		}
		return Identity{}, ErrUnauthenticated
	}
	return IdentityFor(u, "session"), nil
}

// session resolves the session cookie at the given stage, enforcing absolute
// and idle expiry, and loads its user.
func (a *LocalAuth) session(r *http.Request, stage string) (store.UserSession, store.User, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return store.UserSession{}, store.User{}, ErrUnauthenticated
	}
	ctx := r.Context()
	s, err := a.cfg.Store.GetSession(ctx, sha256Hex(c.Value))
	if errors.Is(err, store.ErrNotFound) {
		return s, store.User{}, ErrUnauthenticated
	}
	if err != nil {
		return s, store.User{}, err
	}
	now := a.Now()
	if s.Stage != stage || now.After(s.ExpiresAt) || now.Sub(s.LastSeen) > a.cfg.IdleTimeout {
		if now.After(s.ExpiresAt) || now.Sub(s.LastSeen) > a.cfg.IdleTimeout {
			_ = a.cfg.Store.DeleteSession(ctx, s.IDSHA256)
		}
		return s, store.User{}, ErrUnauthenticated
	}
	u, err := a.cfg.Store.GetUser(ctx, s.Email)
	if errors.Is(err, store.ErrNotFound) {
		return s, u, ErrUnauthenticated
	}
	if err != nil {
		return s, u, err
	}
	if now.Sub(s.LastSeen) > touchEvery {
		_ = a.cfg.Store.TouchSession(ctx, s.IDSHA256, now)
	}
	return s, u, nil
}

func (a *LocalAuth) fromToken(ctx context.Context, raw string) (Identity, error) {
	if !strings.HasPrefix(raw, tokenPrefix) {
		return Identity{}, ErrUnauthenticated
	}
	t, err := a.cfg.Store.TokenBySHA256(ctx, sha256Hex(raw))
	if errors.Is(err, store.ErrNotFound) {
		return Identity{}, ErrUnauthenticated
	}
	if err != nil {
		return Identity{}, err
	}
	now := a.Now()
	if !t.RevokedAt.IsZero() || now.After(t.ExpiresAt) {
		return Identity{}, ErrUnauthenticated
	}
	u, err := a.cfg.Store.GetUser(ctx, t.Email)
	if err != nil || !usable(u) {
		return Identity{}, ErrUnauthenticated
	}
	if now.Sub(t.LastUsedAt) > touchEvery {
		_ = a.cfg.Store.TouchToken(ctx, t.ID, now)
	}
	return IdentityFor(u, "token"), nil
}

func (a *LocalAuth) csrfFor(sessionSHA string) string {
	return csrfMAC(a.cfg.SessionKey, sessionSHA)
}

func (a *LocalAuth) CSRFToken(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return ""
	}
	return a.csrfFor(sha256Hex(c.Value))
}

// ---- sessions -----------------------------------------------------------------

func (a *LocalAuth) startSession(w http.ResponseWriter, r *http.Request, email, stage string) error {
	// A new ID at every stage: no session fixation.
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		_ = a.cfg.Store.DeleteSession(r.Context(), sha256Hex(c.Value))
	}
	now := a.Now()
	ttl := a.cfg.SessionTTL
	if stage == store.StageMFA {
		ttl = mfaStageTTL
	}
	id := randSecret(32)
	if err := a.cfg.Store.CreateSession(r.Context(), store.UserSession{IDSHA256: sha256Hex(id), Email: email,
		Stage: stage, CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(ttl)}); err != nil {
		return err
	}
	setCookie(w, sessionCookie, id, ttl)
	return nil
}

func (a *LocalAuth) audit(ctx context.Context, actor, action string, detail map[string]any) {
	var d []byte
	if detail != nil {
		d = mustJSON(detail)
	}
	_ = a.cfg.Store.Audit(ctx, store.AuditEvent{At: a.Now(), Actor: actor, Action: action, Detail: d})
}

// ---- routes -------------------------------------------------------------------

func (a *LocalAuth) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", a.loginPage)
	mux.HandleFunc("POST /auth/login", a.loginSubmit)
	mux.HandleFunc("GET /auth/mfa", a.mfaPage)
	mux.HandleFunc("POST /auth/mfa", a.mfaSubmit)
	mux.HandleFunc("GET /auth/register", a.registerPage)
	mux.HandleFunc("POST /auth/register", a.registerSubmit)
	mux.HandleFunc("POST /auth/logout", a.logout)
}

type authView struct {
	Next    string
	Email   string
	Name    string
	Error   string
	Notice  string
	Domains []string
	// MFA enrolment
	Enrol      bool
	Secret     string // grouped for reading
	OTPAuthURI string
}

func renderAuth(w http.ResponseWriter, code int, page, title string, v authView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = pages[page].Execute(w, pageData{Title: title, Data: v})
}

func (a *LocalAuth) loginPage(w http.ResponseWriter, r *http.Request) {
	renderAuth(w, http.StatusOK, "login", "Sign in", authView{Next: SafeNext(r.URL.Query().Get("next"))})
}

// crossSite refuses pre-session form posts from other sites (login CSRF).
func crossSite(w http.ResponseWriter, r *http.Request) bool {
	if !sameOrigin(r) {
		http.Error(w, "cross-site request refused", http.StatusForbidden)
		return true
	}
	return false
}

const loginFailed = "Email or password is wrong, or the account is locked."

func (a *LocalAuth) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if crossSite(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	email, pw := NormalizeEmail(r.PostFormValue("email")), r.PostFormValue("password")
	next := SafeNext(r.PostFormValue("next"))
	fail := func(msg string) {
		renderAuth(w, http.StatusUnauthorized, "login", "Sign in", authView{Next: next, Email: email, Error: msg})
	}
	ctx := r.Context()
	u, err := a.cfg.Store.GetUser(ctx, email)
	if err != nil || u.Source != "local" || u.PasswordHash == "" {
		VerifyPassword(dummyHash, pw) // same time as a real check
		fail(loginFailed)
		return
	}
	if !a.reserveAttempt(ctx, email, "password") {
		VerifyPassword(dummyHash, pw)
		fail(loginFailed)
		return
	}
	if !VerifyPassword(u.PasswordHash, pw) {
		fail(loginFailed)
		return
	}
	// The count is not cleared here: password and TOTP attempts share one
	// budget until completeLogin, so someone with the password cannot keep
	// guessing codes by signing in again.
	// The password is right: from here the person may learn the account state.
	switch u.Status {
	case store.UserPending:
		fail("Your registration is waiting for an administrator to approve it.")
		return
	case store.UserDisabled:
		fail("This account is disabled. Contact a Forge administrator.")
		return
	}
	if RequiresMFA(u.Roles) {
		if err := a.startSession(w, r, email, store.StageMFA); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/auth/mfa?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	a.completeLogin(w, r, email, next, "password")
}

var errLocked = errors.New("account locked")

// reserveAttempt counts a sign-in attempt before its secret is checked, in
// one transaction with the lock check, so parallel guesses cannot all slip
// in before the first failures are recorded. The attempt that reaches the
// limit sets the lock (and still runs); later ones are refused. Only a
// completed sign-in (every factor) clears the count.
func (a *LocalAuth) reserveAttempt(ctx context.Context, email, factor string) bool {
	locked := false
	u, err := a.cfg.Store.UpdateUser(ctx, email, func(u *store.User) error {
		now := a.Now()
		if now.Before(u.LockedUntil) {
			return errLocked
		}
		u.FailedLogins++
		if u.FailedLogins >= maxFailedLogins {
			u.LockedUntil, u.FailedLogins, locked = now.Add(lockoutDuration), 0, true
		}
		return nil
	})
	if err != nil {
		return false
	}
	if locked {
		a.audit(ctx, email, "user-locked", map[string]any{"factor": factor, "until": u.LockedUntil})
	}
	return true
}

func (a *LocalAuth) completeLogin(w http.ResponseWriter, r *http.Request, email, next, how string) {
	ctx := r.Context()
	if _, err := a.cfg.Store.UpdateUser(ctx, email, func(u *store.User) error {
		u.FailedLogins, u.LockedUntil, u.LastLoginAt = 0, time.Time{}, a.Now()
		return nil
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := a.startSession(w, r, email, store.StageFull); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	a.audit(ctx, email, "user-login", map[string]any{"factors": how})
	http.Redirect(w, r, next, http.StatusSeeOther) // #nosec G710 -- redirect target is a fixed local path prefix or passed through SafeNext
}

// otpauthURI is what authenticator apps import (typed in as a setup key if
// the app cannot read a link).
func (a *LocalAuth) otpauthURI(email, secret string) string {
	label := url.PathEscape(a.cfg.Issuer + ":" + email)
	q := url.Values{"secret": {secret}, "issuer": {a.cfg.Issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func groupSecret(s string) string {
	var b strings.Builder
	for i, c := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// mfaView prepares the second-factor page; for a user without TOTP it
// creates (once) the secret to enrol.
func (a *LocalAuth) mfaView(ctx context.Context, u store.User, next string) (authView, error) {
	v := authView{Next: next, Email: u.Email}
	if u.TOTPEnabled {
		return v, nil
	}
	if u.TOTPSecret == "" {
		sec, err := NewTOTPSecret()
		if err != nil {
			return v, err
		}
		sealed, err := seal(a.cfg.SessionKey, sec)
		if err != nil {
			return v, err
		}
		if u, err = a.cfg.Store.UpdateUser(ctx, u.Email, func(x *store.User) error {
			if x.TOTPSecret == "" {
				x.TOTPSecret = sealed
			}
			return nil
		}); err != nil {
			return v, err
		}
	}
	sec, err := unseal(a.cfg.SessionKey, u.TOTPSecret)
	if err != nil {
		return v, err
	}
	v.Enrol, v.Secret, v.OTPAuthURI = true, groupSecret(sec), a.otpauthURI(u.Email, sec)
	return v, nil
}

func (a *LocalAuth) mfaPage(w http.ResponseWriter, r *http.Request) {
	_, u, err := a.session(r, store.StageMFA)
	if err != nil {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	v, err := a.mfaView(r.Context(), u, SafeNext(r.URL.Query().Get("next")))
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	renderAuth(w, http.StatusOK, "mfa", "Second factor", v)
}

func (a *LocalAuth) mfaSubmit(w http.ResponseWriter, r *http.Request) {
	if crossSite(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	_, u, err := a.session(r, store.StageMFA)
	if err != nil {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	next := SafeNext(r.PostFormValue("next"))
	now := a.Now()
	if u.Status != store.UserActive || !a.reserveAttempt(ctx, u.Email, "totp") {
		_ = a.cfg.Store.DeleteUserSessions(ctx, u.Email)
		renderAuth(w, http.StatusUnauthorized, "login", "Sign in", authView{Next: next, Email: u.Email, Error: loginFailed})
		return
	}
	enrolling := !u.TOTPEnabled
	var step int64
	ok := false
	if sec, err := unseal(a.cfg.SessionKey, u.TOTPSecret); err == nil && u.TOTPSecret != "" {
		step, ok = VerifyTOTP(sec, r.PostFormValue("code"), now, u.TOTPLastStep)
	}
	if ok {
		// Record the step atomically so the same code cannot be used twice,
		// even by two requests racing.
		_, err = a.cfg.Store.UpdateUser(ctx, u.Email, func(x *store.User) error {
			if step <= x.TOTPLastStep {
				return errors.New("code already used")
			}
			x.TOTPLastStep, x.TOTPEnabled = step, true
			return nil
		})
		ok = err == nil
	}
	if !ok {
		v, verr := a.mfaView(ctx, u, next)
		if verr != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		v.Error = "That code is not valid. Use the current 6-digit code from your authenticator app."
		renderAuth(w, http.StatusUnauthorized, "mfa", "Second factor", v)
		return
	}
	if enrolling {
		a.audit(ctx, u.Email, "user-mfa-enrolled", nil)
	}
	a.completeLogin(w, r, u.Email, next, "password+totp")
}

func (a *LocalAuth) registerPage(w http.ResponseWriter, _ *http.Request) {
	renderAuth(w, http.StatusOK, "register", "Register", authView{Domains: a.cfg.EmailDomains})
}

func validName(n string) bool {
	return n != "" && len(n) <= 100 && strings.IndexFunc(n, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func (a *LocalAuth) registerSubmit(w http.ResponseWriter, r *http.Request) {
	if crossSite(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	email := NormalizeEmail(r.PostFormValue("email"))
	name := strings.TrimSpace(r.PostFormValue("name"))
	pw, pw2 := r.PostFormValue("password"), r.PostFormValue("password2")
	v := authView{Email: email, Name: name, Domains: a.cfg.EmailDomains}
	bad := func(msg string) {
		v.Error = msg
		renderAuth(w, http.StatusBadRequest, "register", "Register", v)
	}
	switch {
	case !emailRe.MatchString(email) || !a.domainAllowed(email):
		bad("Use your work email address (" + strings.Join(a.cfg.EmailDomains, ", ") + ").")
		return
	case !validName(name):
		bad("Enter your name (up to 100 characters).")
		return
	case pw != pw2:
		bad("The passwords do not match.")
		return
	}
	if err := CheckPassword(pw, email); err != nil {
		bad(capitalize(err.Error()) + ".")
		return
	}
	hash, err := HashPassword(pw)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := a.Now()
	err = a.cfg.Store.CreateUser(r.Context(), store.User{Email: email, Name: name, Status: store.UserPending,
		Source: "local", PasswordHash: hash, CreatedAt: now, PasswordChangedAt: now})
	switch {
	case err == nil:
		a.audit(r.Context(), email, "user-register", nil)
	case errors.Is(err, store.ErrUserExists):
		// Same answer as a new registration: no account enumeration.
	default:
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	renderAuth(w, http.StatusOK, "login", "Sign in", authView{Next: "/", Notice: "Registration received. An administrator " +
		"will check it and assign your team and role; you can sign in once it is approved."})
}

func (a *LocalAuth) logout(w http.ResponseWriter, r *http.Request) {
	if _, err := a.Identify(r); errors.Is(err, ErrCSRF) {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		_ = a.cfg.Store.DeleteSession(r.Context(), sha256Hex(c.Value))
	}
	setCookie(w, sessionCookie, "", -1)
	http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
}

// ---- helpers shared with account and admin pages ---------------------------------

// NewAPIToken returns the plaintext token (shown once) and its record.
func NewAPIToken(email, name string, days int, now time.Time) (string, store.APIToken) {
	if days <= 0 {
		days = defaultTokenDays
	}
	days = min(days, maxTokenDays)
	raw := tokenPrefix + randSecret(32)
	return raw, store.APIToken{ID: randSecret(9), Email: email, Name: name, TokenSHA256: sha256Hex(raw),
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(days) * 24 * time.Hour)}
}

func parseTeams(s string) ([]string, error) {
	var out []string
	for t := range strings.SplitSeq(s, ",") {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		if !teamRe.MatchString(t) {
			return nil, fmt.Errorf("invalid team %q (lowercase letters, digits, hyphens)", t)
		}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out, nil
}
