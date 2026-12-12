package api

// Portal pages for local accounts: /account (own password and API tokens)
// and /admin/users (approve registrations, roles and teams, disable, reset
// MFA, unlock). Both work only from a browser session, never with an API
// token, so a leaked token cannot mint more tokens or change accounts.

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

const maxActiveTokens = 10

func (s *Server) local() *LocalAuth {
	la, _ := s.Auth.(*LocalAuth)
	return la
}

func (s *Server) accountRoutes(mux *http.ServeMux) {
	if s.local() == nil {
		return
	}
	mux.Handle("GET /account", s.page(s.sessionOnly(s.pageAccount)))
	mux.Handle("POST /account/password", s.page(s.sessionOnly(s.pageChangePassword)))
	mux.Handle("POST /account/tokens", s.page(s.sessionOnly(s.pageCreateToken)))
	mux.Handle("POST /account/tokens/{tid}/revoke", s.page(s.sessionOnly(s.pageRevokeToken)))
	mux.Handle("GET /admin/users", s.page(s.adminOnly(s.pageUsers)))
	mux.Handle("GET /admin/users/{email}", s.page(s.adminOnly(s.pageUser)))
	mux.Handle("POST /admin/users/{email}", s.page(s.adminOnly(s.pageUserUpdate)))
}

func (s *Server) sessionOnly(h authedHandler) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, id Identity) {
		if id.Via != "session" {
			s.render(w, r, id, http.StatusForbidden, "error", "Forbidden", "Account settings need a browser sign-in, not an API token.")
			return
		}
		h(w, r, id)
	}
}

func (s *Server) adminOnly(h authedHandler) authedHandler {
	return s.sessionOnly(func(w http.ResponseWriter, r *http.Request, id Identity) {
		if !id.Has(RoleAdmin) {
			s.render(w, r, id, http.StatusForbidden, "error", "Forbidden", "Only Forge administrators manage user accounts.")
			return
		}
		h(w, r, id)
	})
}

// ---- /account -------------------------------------------------------------------

type accountView struct {
	User     store.User
	MFA      bool // required for this account's roles
	Tokens   []store.APIToken
	NewToken string // plaintext, shown once
	Error    string
	Notice   string
	Now      time.Time
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, id Identity, code int, v accountView) {
	la := s.local()
	u, err := la.cfg.Store.GetUser(r.Context(), id.Email)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	toks, err := la.cfg.Store.ListTokens(r.Context(), id.Email)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	v.User, v.MFA, v.Tokens, v.Now = u, RequiresMFA(u.Roles), toks, la.Now()
	s.render(w, r, id, code, "account", "Account", v)
}

func (s *Server) pageAccount(w http.ResponseWriter, r *http.Request, id Identity) {
	v := accountView{}
	if r.URL.Query().Get("changed") == "1" {
		v.Notice = "Password changed. Other browsers were signed out and your API tokens were revoked."
	}
	s.renderAccount(w, r, id, http.StatusOK, v)
}

func (s *Server) pageChangePassword(w http.ResponseWriter, r *http.Request, id Identity) {
	la := s.local()
	ctx := r.Context()
	cur, pw, pw2 := r.PostFormValue("current"), r.PostFormValue("password"), r.PostFormValue("password2")
	u, err := la.cfg.Store.GetUser(ctx, id.Email)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	bad := func(msg string) { s.renderAccount(w, r, id, http.StatusBadRequest, accountView{Error: msg}) }
	if u.Source != "local" {
		bad("This account signs in through single sign-on; change the password there.")
		return
	}
	// Same attempt limit as sign-in: a stolen session cannot guess the
	// current password without bound.
	if !la.reserveAttempt(ctx, u.Email, "password-change") || !VerifyPassword(u.PasswordHash, cur) {
		bad("The current password is wrong, or the account is locked for 15 minutes after too many attempts.")
		return
	}
	if pw != pw2 {
		bad("The new passwords do not match.")
		return
	}
	if err := CheckPassword(pw, u.Email); err != nil {
		bad(capitalize(err.Error()) + ".")
		return
	}
	hash, err := HashPassword(pw)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	if _, err := la.cfg.Store.UpdateUser(ctx, u.Email, func(x *store.User) error {
		x.PasswordHash, x.PasswordChangedAt = hash, la.Now()
		x.FailedLogins, x.LockedUntil = 0, time.Time{}
		return nil
	}); err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	// Sign out everywhere else and revoke API tokens (one may have been minted
	// with a stolen session); keep this browser signed in with a new session.
	if err := la.cfg.Store.RevokeUserTokens(ctx, u.Email, la.Now()); err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	if err := la.cfg.Store.DeleteUserSessions(ctx, u.Email); err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	if err := la.startSession(w, r, u.Email, store.StageFull); err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	la.audit(ctx, u.Email, "user-password-changed", nil)
	http.Redirect(w, r, "/account?changed=1", http.StatusSeeOther)
}

func validTokenName(n string) bool {
	return n != "" && len(n) <= 60 && strings.IndexFunc(n, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func (s *Server) pageCreateToken(w http.ResponseWriter, r *http.Request, id Identity) {
	la := s.local()
	ctx := r.Context()
	name := strings.TrimSpace(r.PostFormValue("name"))
	days, _ := strconv.Atoi(r.PostFormValue("days"))
	if !validTokenName(name) {
		s.renderAccount(w, r, id, http.StatusBadRequest, accountView{Error: "Give the token a name (up to 60 characters), such as \"laptop forgectl\"."})
		return
	}
	if days < 1 || days > maxTokenDays {
		s.renderAccount(w, r, id, http.StatusBadRequest, accountView{Error: "Choose a lifetime between 1 and 90 days."})
		return
	}
	toks, err := la.cfg.Store.ListTokens(ctx, id.Email)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	now := la.Now()
	active := 0
	for _, t := range toks {
		if t.RevokedAt.IsZero() && now.Before(t.ExpiresAt) {
			active++
		}
	}
	if active >= maxActiveTokens {
		s.renderAccount(w, r, id, http.StatusBadRequest, accountView{Error: "You have 10 active tokens. Revoke one you no longer use first."})
		return
	}
	raw, t := NewAPIToken(id.Email, name, days, now)
	if err := la.cfg.Store.CreateToken(ctx, t); err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	la.audit(ctx, id.Email, "token-create", map[string]any{"token": t.ID, "name": name, "expires": t.ExpiresAt})
	s.renderAccount(w, r, id, http.StatusOK, accountView{NewToken: raw})
}

func (s *Server) pageRevokeToken(w http.ResponseWriter, r *http.Request, id Identity) {
	la := s.local()
	tid := r.PathValue("tid")
	err := la.cfg.Store.RevokeToken(r.Context(), id.Email, tid, la.Now())
	if errors.Is(err, store.ErrNotFound) {
		s.renderAccount(w, r, id, http.StatusNotFound, accountView{Error: "No such token."})
		return
	}
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	la.audit(r.Context(), id.Email, "token-revoke", map[string]any{"token": tid})
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// ---- /admin/users ------------------------------------------------------------------

type usersView struct {
	Users []store.User
	Now   time.Time
}

func (s *Server) pageUsers(w http.ResponseWriter, r *http.Request, id Identity) {
	la := s.local()
	us, err := la.cfg.Store.ListUsers(r.Context())
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	s.render(w, r, id, http.StatusOK, "users", "Users", usersView{Users: us, Now: la.Now()})
}

type userView struct {
	User     store.User
	Roles    []string // assignable
	Teams    string
	Approver string
	MFA      bool
	Self     bool
	Locked   bool
	Error    string
	Notice   string
}

func (s *Server) renderUser(w http.ResponseWriter, r *http.Request, id Identity, code int, email string, v userView) {
	la := s.local()
	u, err := la.cfg.Store.GetUser(r.Context(), email)
	if errors.Is(err, store.ErrNotFound) {
		s.render(w, r, id, http.StatusNotFound, "error", "Not found", "No such user.")
		return
	}
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	v.User, v.Roles, v.MFA, v.Self = u, AssignableRoles, RequiresMFA(u.Roles), u.Email == id.Email
	v.Locked = la.Now().Before(u.LockedUntil)
	if v.Teams == "" && v.Approver == "" {
		v.Teams, v.Approver = strings.Join(u.Teams, ", "), strings.Join(u.ApproverFor, ", ")
	}
	s.render(w, r, id, code, "user", "User "+u.Email, v)
}

func (s *Server) pageUser(w http.ResponseWriter, r *http.Request, id Identity) {
	v := userView{}
	if r.URL.Query().Get("saved") == "1" {
		v.Notice = "Saved. The user's sessions were signed out so the change applies now."
	}
	s.renderUser(w, r, id, http.StatusOK, NormalizeEmail(r.PathValue("email")), v)
}

func (s *Server) pageUserUpdate(w http.ResponseWriter, r *http.Request, id Identity) {
	la := s.local()
	ctx := r.Context()
	email := NormalizeEmail(r.PathValue("email"))
	action := r.PostFormValue("action")
	self := email == id.Email
	v := userView{Teams: r.PostFormValue("teams"), Approver: r.PostFormValue("approverFor")}
	bad := func(msg string) {
		v.Error = msg
		s.renderUser(w, r, id, http.StatusBadRequest, email, v)
	}

	var change func(u *store.User) error
	detail := map[string]any{"user": email}
	// The editing admin cannot remove their own admin role or disable
	// themselves, and is re-checked under adminMu below, so an active
	// administrator always remains (within one forge-api instance).
	revokeTokens := false
	switch action {
	case "save", "approve":
		roles := slices.DeleteFunc(r.PostForm["roles"], func(x string) bool { return !slices.Contains(AssignableRoles, x) })
		slices.Sort(roles)
		roles = slices.Compact(roles)
		teams, err := parseTeams(v.Teams)
		if err != nil {
			bad(capitalize(err.Error()) + ".")
			return
		}
		approverFor, err := parseTeams(v.Approver)
		if err != nil {
			bad(capitalize(err.Error()) + ".")
			return
		}
		switch {
		case action == "approve" && len(roles) == 0:
			bad("Give the user at least one role when approving.")
			return
		case slices.Contains(roles, RoleRequester) && len(teams) == 0:
			bad("A requester needs a team: requests and quotas belong to a team.")
			return
		case slices.Contains(roles, RoleApprover) && len(approverFor) == 0:
			bad("An approver needs the teams they approve for.")
			return
		case self && !slices.Contains(roles, RoleAdmin):
			bad("You cannot remove your own administrator role. Ask another administrator.")
			return
		}
		detail["roles"], detail["teams"], detail["approverFor"] = roles, teams, approverFor
		change = func(u *store.User) error {
			if action == "approve" {
				if u.Status != store.UserPending {
					return errors.New("this registration is no longer pending")
				}
				u.Status, u.ApprovedAt, u.ApprovedBy = store.UserActive, la.Now(), id.Email
			}
			u.Roles, u.Teams, u.ApproverFor = roles, teams, approverFor
			return nil
		}
	case "disable":
		if self {
			bad("You cannot disable your own account.")
			return
		}
		revokeTokens = true
		change = func(u *store.User) error { u.Status = store.UserDisabled; return nil }
	case "enable":
		change = func(u *store.User) error {
			if u.Status != store.UserDisabled {
				return errors.New("the account is not disabled")
			}
			u.Status = store.UserActive
			if u.ApprovedAt.IsZero() {
				u.ApprovedAt, u.ApprovedBy = la.Now(), id.Email
			}
			return nil
		}
	case "reset-mfa": // the second factor may be compromised: tokens go too
		revokeTokens = true
		change = func(u *store.User) error {
			// Keep TOTPLastStep: codes from the old secret stay refused.
			u.TOTPSecret, u.TOTPEnabled = "", false
			return nil
		}
	case "unlock":
		change = func(u *store.User) error { u.LockedUntil, u.FailedLogins = time.Time{}, 0; return nil }
	default:
		bad("Unknown action.")
		return
	}

	// Serialize account changes and re-check the editor: two admins removing
	// each other at the same moment must not leave none.
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	if me, err := la.cfg.Store.GetUser(ctx, id.Email); err != nil || !usable(me) || !slices.Contains(me.Roles, RoleAdmin) {
		s.render(w, r, id, http.StatusForbidden, "error", "Forbidden", "Your administrator access has changed. Sign in again.")
		return
	}
	if _, err := la.cfg.Store.UpdateUser(ctx, email, change); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.render(w, r, id, http.StatusNotFound, "error", "Not found", "No such user.")
			return
		}
		bad(capitalize(err.Error()) + ".")
		return
	}
	if revokeTokens {
		if err := la.cfg.Store.RevokeUserTokens(ctx, email, la.Now()); err != nil {
			s.renderErr(w, r, id, err)
			return
		}
	}
	if err := la.cfg.Store.DeleteUserSessions(ctx, email); err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	la.audit(ctx, id.Email, "user-"+action, detail)
	http.Redirect(w, r, "/admin/users/"+url.PathEscape(email)+"?saved=1", http.StatusSeeOther)
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
