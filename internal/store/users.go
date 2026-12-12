package store

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// User status.
const (
	UserPending  = "pending"  // registered, waiting for an admin
	UserActive   = "active"   // may sign in
	UserDisabled = "disabled" // may not sign in; sessions and tokens stop working
)

// Session stage: "mfa" means the password was right but the second factor
// (or its enrolment) is still due; only "full" sessions reach Forge.
const (
	StageMFA  = "mfa"
	StageFull = "full"
)

var (
	ErrUserExists = errors.New("store: user already exists")
)

// User is a Forge account. Email (lower case) is the key, shared with the
// requests' owner field, so local and SSO accounts name people the same way.
type User struct {
	Email             string    `json:"email"`
	Name              string    `json:"name"`
	Status            string    `json:"status"`
	Source            string    `json:"source"` // local | oidc
	Roles             []string  `json:"roles"`
	Teams             []string  `json:"teams"`
	ApproverFor       []string  `json:"approverFor"`
	PasswordHash      string    `json:"-"`
	TOTPSecret        string    `json:"-"` // sealed
	TOTPEnabled       bool      `json:"totpEnabled"`
	TOTPLastStep      int64     `json:"-"`
	FailedLogins      int       `json:"failedLogins"`
	LockedUntil       time.Time `json:"lockedUntil,omitzero"`
	CreatedAt         time.Time `json:"createdAt"`
	ApprovedAt        time.Time `json:"approvedAt,omitzero"`
	ApprovedBy        string    `json:"approvedBy,omitempty"`
	LastLoginAt       time.Time `json:"lastLoginAt,omitzero"`
	PasswordChangedAt time.Time `json:"passwordChangedAt,omitzero"`
}

func (u User) clone() User {
	u.Roles, u.Teams, u.ApproverFor = slices.Clone(u.Roles), slices.Clone(u.Teams), slices.Clone(u.ApproverFor)
	return u
}

// UserSession is a server-side browser session; the cookie holds the ID,
// the store only its SHA-256.
type UserSession struct {
	IDSHA256  string
	Email     string
	Stage     string
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
}

// APIToken is a personal access token; only its SHA-256 is stored.
type APIToken struct {
	ID          string    `json:"id"`
	Email       string    `json:"email"`
	Name        string    `json:"name"`
	TokenSHA256 string    `json:"-"`
	CreatedAt   time.Time `json:"createdAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
	LastUsedAt  time.Time `json:"lastUsedAt,omitzero"`
	RevokedAt   time.Time `json:"revokedAt,omitzero"`
}

type UserStore interface {
	CreateUser(ctx context.Context, u User) error // ErrUserExists
	GetUser(ctx context.Context, email string) (User, error)
	ListUsers(ctx context.Context) ([]User, error) // pending first, then by email
	// UpdateUser applies fn to the stored user atomically; an error from fn
	// aborts without writing.
	UpdateUser(ctx context.Context, email string, fn func(*User) error) (User, error)

	CreateSession(ctx context.Context, s UserSession) error
	GetSession(ctx context.Context, idSHA256 string) (UserSession, error)
	TouchSession(ctx context.Context, idSHA256 string, at time.Time) error
	DeleteSession(ctx context.Context, idSHA256 string) error
	DeleteUserSessions(ctx context.Context, email string) error

	CreateToken(ctx context.Context, t APIToken) error
	TokenBySHA256(ctx context.Context, sha string) (APIToken, error)
	ListTokens(ctx context.Context, email string) ([]APIToken, error)
	RevokeToken(ctx context.Context, email, id string, at time.Time) error
	// RevokeUserTokens revokes every token of a user that is not revoked yet.
	RevokeUserTokens(ctx context.Context, email string, at time.Time) error
	TouchToken(ctx context.Context, id string, at time.Time) error
}

func sortUsers(us []User) {
	sort.SliceStable(us, func(i, j int) bool {
		pi, pj := us[i].Status == UserPending, us[j].Status == UserPending
		if pi != pj {
			return pi
		}
		return us[i].Email < us[j].Email
	})
}

// ---- Memory ----------------------------------------------------------------

type memUsers struct {
	users    map[string]User
	sessions map[string]UserSession
	tokens   map[string]APIToken // by ID
}

func (m *Memory) u() *memUsers {
	if m.accounts == nil {
		m.accounts = &memUsers{users: map[string]User{}, sessions: map[string]UserSession{}, tokens: map[string]APIToken{}}
	}
	return m.accounts
}

func (m *Memory) CreateUser(_ context.Context, u User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.u().users[u.Email]; ok {
		return ErrUserExists
	}
	m.u().users[u.Email] = u.clone()
	return nil
}

func (m *Memory) GetUser(_ context.Context, email string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.u().users[email]
	if !ok {
		return User{}, ErrNotFound
	}
	return u.clone(), nil
}

func (m *Memory) ListUsers(_ context.Context) ([]User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]User, 0, len(m.u().users))
	for _, u := range m.u().users {
		out = append(out, u.clone())
	}
	sortUsers(out)
	return out, nil
}

func (m *Memory) UpdateUser(_ context.Context, email string, fn func(*User) error) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.u().users[email]
	if !ok {
		return User{}, ErrNotFound
	}
	u = u.clone()
	if err := fn(&u); err != nil {
		return User{}, err
	}
	u.Email = email
	m.u().users[email] = u.clone()
	return u, nil
}

func (m *Memory) CreateSession(_ context.Context, s UserSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.u().users[s.Email]; !ok {
		return ErrNotFound
	}
	m.u().sessions[s.IDSHA256] = s
	return nil
}

func (m *Memory) GetSession(_ context.Context, id string) (UserSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.u().sessions[id]
	if !ok {
		return UserSession{}, ErrNotFound
	}
	return s, nil
}

func (m *Memory) TouchSession(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.u().sessions[id]; ok {
		s.LastSeen = at
		m.u().sessions[id] = s
	}
	return nil
}

func (m *Memory) DeleteSession(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.u().sessions, id)
	return nil
}

func (m *Memory) DeleteUserSessions(_ context.Context, email string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, s := range m.u().sessions {
		if s.Email == email {
			delete(m.u().sessions, k)
		}
	}
	return nil
}

func (m *Memory) CreateToken(_ context.Context, t APIToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.u().users[t.Email]; !ok {
		return ErrNotFound
	}
	m.u().tokens[t.ID] = t
	return nil
}

func (m *Memory) TokenBySHA256(_ context.Context, sha string) (APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.u().tokens {
		if t.TokenSHA256 == sha {
			return t, nil
		}
	}
	return APIToken{}, ErrNotFound
}

func (m *Memory) ListTokens(_ context.Context, email string) ([]APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []APIToken
	for _, t := range m.u().tokens {
		if t.Email == email {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) RevokeToken(_ context.Context, email, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.u().tokens[id]
	if !ok || t.Email != email {
		return ErrNotFound
	}
	if t.RevokedAt.IsZero() {
		t.RevokedAt = at
		m.u().tokens[id] = t
	}
	return nil
}

func (m *Memory) RevokeUserTokens(_ context.Context, email string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, t := range m.u().tokens {
		if t.Email == email && t.RevokedAt.IsZero() {
			t.RevokedAt = at
			m.u().tokens[id] = t
		}
	}
	return nil
}

func (m *Memory) TouchToken(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.u().tokens[id]; ok {
		t.LastUsedAt = at
		m.u().tokens[id] = t
	}
	return nil
}

// ---- Postgres --------------------------------------------------------------

const userCols = `email, name, status, source, roles, teams, approver_for, password_hash, totp_secret,
	totp_enabled, totp_last_step, failed_logins, locked_until, created_at, approved_at, approved_by,
	last_login_at, password_changed_at`

func scanUser(row pgx.Row) (User, error) {
	var u User
	var locked, approved, last, changed *time.Time
	err := row.Scan(&u.Email, &u.Name, &u.Status, &u.Source, &u.Roles, &u.Teams, &u.ApproverFor,
		&u.PasswordHash, &u.TOTPSecret, &u.TOTPEnabled, &u.TOTPLastStep, &u.FailedLogins, &locked,
		&u.CreatedAt, &approved, &u.ApprovedBy, &last, &changed)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.CreatedAt = u.CreatedAt.UTC()
	for _, p := range []struct {
		src *time.Time
		dst *time.Time
	}{{locked, &u.LockedUntil}, {approved, &u.ApprovedAt}, {last, &u.LastLoginAt}, {changed, &u.PasswordChangedAt}} {
		if p.src != nil {
			*p.dst = p.src.UTC()
		}
	}
	return u, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func userArgs(u User) []any {
	return []any{u.Email, u.Name, u.Status, u.Source, nonNil(u.Roles), nonNil(u.Teams), nonNil(u.ApproverFor),
		u.PasswordHash, u.TOTPSecret, u.TOTPEnabled, u.TOTPLastStep, u.FailedLogins, nullTime(u.LockedUntil),
		u.CreatedAt, nullTime(u.ApprovedAt), u.ApprovedBy, nullTime(u.LastLoginAt), nullTime(u.PasswordChangedAt)}
}

func (p *Postgres) CreateUser(ctx context.Context, u User) error {
	_, err := p.Pool.Exec(ctx, `INSERT INTO users (`+userCols+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`, userArgs(u)...)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrUserExists
	}
	return err
}

func (p *Postgres) GetUser(ctx context.Context, email string) (User, error) {
	return scanUser(p.Pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE email = $1`, email))
}

func (p *Postgres) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := p.Pool.Query(ctx, `SELECT `+userCols+` FROM users`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	sortUsers(out)
	return out, rows.Err()
}

func (p *Postgres) UpdateUser(ctx context.Context, email string, fn func(*User) error) (User, error) {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback(ctx)
	u, err := scanUser(tx.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE email = $1 FOR UPDATE`, email))
	if err != nil {
		return User{}, err
	}
	if err := fn(&u); err != nil {
		return User{}, err
	}
	u.Email = email
	if _, err := tx.Exec(ctx, `UPDATE users SET (`+userCols+`) =
		($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18) WHERE email = $1`, userArgs(u)...); err != nil {
		return User{}, err
	}
	return u, tx.Commit(ctx)
}

func (p *Postgres) CreateSession(ctx context.Context, s UserSession) error {
	_, err := p.Pool.Exec(ctx, `INSERT INTO user_sessions (id_sha256, email, stage, created_at, last_seen, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, s.IDSHA256, s.Email, s.Stage, s.CreatedAt, s.LastSeen, s.ExpiresAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return ErrNotFound
	}
	return err
}

func (p *Postgres) GetSession(ctx context.Context, id string) (UserSession, error) {
	var s UserSession
	err := p.Pool.QueryRow(ctx, `SELECT id_sha256, email, stage, created_at, last_seen, expires_at
		FROM user_sessions WHERE id_sha256 = $1`, id).Scan(&s.IDSHA256, &s.Email, &s.Stage, &s.CreatedAt, &s.LastSeen, &s.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return UserSession{}, ErrNotFound
	}
	s.CreatedAt, s.LastSeen, s.ExpiresAt = s.CreatedAt.UTC(), s.LastSeen.UTC(), s.ExpiresAt.UTC()
	return s, err
}

func (p *Postgres) TouchSession(ctx context.Context, id string, at time.Time) error {
	_, err := p.Pool.Exec(ctx, `UPDATE user_sessions SET last_seen = $2 WHERE id_sha256 = $1`, id, at)
	return err
}

func (p *Postgres) DeleteSession(ctx context.Context, id string) error {
	_, err := p.Pool.Exec(ctx, `DELETE FROM user_sessions WHERE id_sha256 = $1`, id)
	return err
}

func (p *Postgres) DeleteUserSessions(ctx context.Context, email string) error {
	_, err := p.Pool.Exec(ctx, `DELETE FROM user_sessions WHERE email = $1`, email)
	return err
}

const tokenCols = `id, email, name, token_sha256, created_at, expires_at, last_used_at, revoked_at` // #nosec G101 -- column-name list, not a credential

func scanToken(row pgx.Row) (APIToken, error) {
	var t APIToken
	var used, revoked *time.Time
	err := row.Scan(&t.ID, &t.Email, &t.Name, &t.TokenSHA256, &t.CreatedAt, &t.ExpiresAt, &used, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIToken{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, err
	}
	t.CreatedAt, t.ExpiresAt = t.CreatedAt.UTC(), t.ExpiresAt.UTC()
	if used != nil {
		t.LastUsedAt = used.UTC()
	}
	if revoked != nil {
		t.RevokedAt = revoked.UTC()
	}
	return t, nil
}

func (p *Postgres) CreateToken(ctx context.Context, t APIToken) error {
	_, err := p.Pool.Exec(ctx, `INSERT INTO api_tokens (id, email, name, token_sha256, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, t.ID, t.Email, t.Name, t.TokenSHA256, t.CreatedAt, t.ExpiresAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return ErrNotFound
	}
	return err
}

func (p *Postgres) TokenBySHA256(ctx context.Context, sha string) (APIToken, error) {
	return scanToken(p.Pool.QueryRow(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE token_sha256 = $1`, sha))
}

func (p *Postgres) ListTokens(ctx context.Context, email string) ([]APIToken, error) {
	rows, err := p.Pool.Query(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE email = $1 ORDER BY created_at DESC`, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) RevokeToken(ctx context.Context, email, id string, at time.Time) error {
	tag, err := p.Pool.Exec(ctx, `UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, $3)
		WHERE id = $1 AND email = $2`, id, email, at)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (p *Postgres) RevokeUserTokens(ctx context.Context, email string, at time.Time) error {
	_, err := p.Pool.Exec(ctx, `UPDATE api_tokens SET revoked_at = $2 WHERE email = $1 AND revoked_at IS NULL`, email, at)
	return err
}

func (p *Postgres) TouchToken(ctx context.Context, id string, at time.Time) error {
	_, err := p.Pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = $2 WHERE id = $1`, id, at)
	return err
}
