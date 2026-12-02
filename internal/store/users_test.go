package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func userContract(t *testing.T, s Store) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.CreateUser(ctx, User{Email: "b@x.io", Name: "B", Status: UserActive, Source: "local", Roles: []string{"requester"}, CreatedAt: t0}))
	must(s.CreateUser(ctx, User{Email: "a@x.io", Name: "A", Status: UserPending, Source: "local", PasswordHash: "h", CreatedAt: t0}))
	if err := s.CreateUser(ctx, User{Email: "a@x.io", Name: "A2", Status: UserPending, Source: "local", CreatedAt: t0}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate user: %v", err)
	}
	if _, err := s.GetUser(ctx, "nobody@x.io"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
	us, _ := s.ListUsers(ctx)
	if len(us) != 2 || us[0].Email != "a@x.io" {
		t.Fatalf("pending first: %+v", us)
	}

	// UpdateUser is atomic and an error from fn writes nothing.
	u, err := s.UpdateUser(ctx, "a@x.io", func(u *User) error {
		u.Status, u.Roles, u.Teams, u.ApprovedBy, u.ApprovedAt = UserActive, []string{"requester", "approver"}, []string{"pay"}, "admin@x.io", t0
		u.LockedUntil, u.TOTPEnabled, u.TOTPLastStep = t0.Add(time.Hour), true, 42
		return nil
	})
	must(err)
	if got, _ := s.GetUser(ctx, "a@x.io"); got.Status != UserActive || !slices.Equal(got.Roles, u.Roles) ||
		!got.LockedUntil.Equal(t0.Add(time.Hour)) || got.TOTPLastStep != 42 || got.PasswordHash != "h" || got.ApprovedBy != "admin@x.io" {
		t.Fatalf("after update: %+v", got)
	}
	boom := errors.New("boom")
	if _, err := s.UpdateUser(ctx, "a@x.io", func(u *User) error { u.Name = "changed"; return boom }); !errors.Is(err, boom) {
		t.Fatalf("fn error: %v", err)
	}
	if got, _ := s.GetUser(ctx, "a@x.io"); got.Name != "A" {
		t.Fatal("failed update was written")
	}

	// Sessions.
	must(s.CreateSession(ctx, UserSession{IDSHA256: "s1", Email: "a@x.io", Stage: StageFull, CreatedAt: t0, LastSeen: t0, ExpiresAt: t0.Add(8 * time.Hour)}))
	must(s.CreateSession(ctx, UserSession{IDSHA256: "s2", Email: "a@x.io", Stage: StageMFA, CreatedAt: t0, LastSeen: t0, ExpiresAt: t0.Add(time.Hour)}))
	must(s.CreateSession(ctx, UserSession{IDSHA256: "s3", Email: "b@x.io", Stage: StageFull, CreatedAt: t0, LastSeen: t0, ExpiresAt: t0.Add(time.Hour)}))
	if err := s.CreateSession(ctx, UserSession{IDSHA256: "s4", Email: "nobody@x.io", Stage: StageFull, CreatedAt: t0, LastSeen: t0, ExpiresAt: t0}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session for unknown user: %v", err)
	}
	must(s.TouchSession(ctx, "s1", t0.Add(time.Minute)))
	if got, err := s.GetSession(ctx, "s1"); err != nil || got.Stage != StageFull || !got.LastSeen.Equal(t0.Add(time.Minute)) {
		t.Fatalf("session = %+v %v", got, err)
	}
	must(s.DeleteUserSessions(ctx, "a@x.io"))
	for _, id := range []string{"s1", "s2"} {
		if _, err := s.GetSession(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("session %s after DeleteUserSessions: %v", id, err)
		}
	}
	must(s.DeleteSession(ctx, "s3"))
	if _, err := s.GetSession(ctx, "s3"); !errors.Is(err, ErrNotFound) {
		t.Fatal("deleted session still found")
	}

	// Tokens.
	must(s.CreateToken(ctx, APIToken{ID: "t1", Email: "a@x.io", Name: "ci", TokenSHA256: "h1", CreatedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}))
	must(s.CreateToken(ctx, APIToken{ID: "t2", Email: "a@x.io", Name: "laptop", TokenSHA256: "h2", CreatedAt: t0.Add(time.Minute), ExpiresAt: t0.Add(24 * time.Hour)}))
	if got, err := s.TokenBySHA256(ctx, "h1"); err != nil || got.ID != "t1" || got.Email != "a@x.io" {
		t.Fatalf("token by hash: %+v %v", got, err)
	}
	if ts, _ := s.ListTokens(ctx, "a@x.io"); len(ts) != 2 || ts[0].ID != "t2" {
		t.Fatalf("tokens newest first: %+v", ts)
	}
	if err := s.RevokeToken(ctx, "b@x.io", "t1", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking someone else's token: %v", err)
	}
	must(s.RevokeToken(ctx, "a@x.io", "t1", t0.Add(2*time.Hour)))
	must(s.RevokeToken(ctx, "a@x.io", "t1", t0.Add(3*time.Hour))) // keeps the first time
	must(s.TouchToken(ctx, "t2", t0.Add(5*time.Minute)))
	if got, _ := s.TokenBySHA256(ctx, "h1"); !got.RevokedAt.Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("revoked at = %v", got.RevokedAt)
	}
	if got, _ := s.TokenBySHA256(ctx, "h2"); !got.LastUsedAt.Equal(t0.Add(5 * time.Minute)) {
		t.Fatalf("last used = %v", got.LastUsedAt)
	}
	must(s.RevokeUserTokens(ctx, "a@x.io", t0.Add(4*time.Hour)))
	if got, _ := s.TokenBySHA256(ctx, "h1"); !got.RevokedAt.Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("RevokeUserTokens moved an earlier revocation: %v", got.RevokedAt)
	}
	if got, _ := s.TokenBySHA256(ctx, "h2"); !got.RevokedAt.Equal(t0.Add(4 * time.Hour)) {
		t.Fatalf("RevokeUserTokens left a token active: %v", got.RevokedAt)
	}
}

func TestMemoryUsers(t *testing.T) { userContract(t, NewMemory()) }
