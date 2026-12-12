package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Postgres implements Store and imagereg.Registry.
type Postgres struct{ Pool *pgxpool.Pool }

func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect database: %w", err)
	}
	return &Postgres{Pool: pool}, nil
}

func (p *Postgres) Close() { p.Pool.Close() }

// Migrate applies embedded migrations in order, once each, under an advisory
// lock so concurrent forge-api replicas don't race.
func (p *Postgres) Migrate(ctx context.Context) error {
	conn, err := p.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	const lockID = 7_461_726_765 // "forge"
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, lockID); err != nil {
		return err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, lockID)

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, f := range files {
		v, err := strconv.Atoi(strings.SplitN(strings.TrimPrefix(f, "migrations/"), "_", 2)[0])
		if err != nil {
			return fmt.Errorf("migration %s: bad version prefix", f)
		}
		var done bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, v).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		sql, _ := migrations.ReadFile(f)
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			tx.Rollback(ctx) // #nosec G104 -- rollback after failure/commit is best-effort
			return fmt.Errorf("migration %s: %w", f, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, v); err != nil {
			tx.Rollback(ctx) // #nosec G104 -- rollback after failure/commit is best-effort
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

const recordCols = `request_id, owner, team, hostname, role, tier, vcpu, created_at, active, end_reason, ready_at, stopped, image_ref`

func scanRecord(row pgx.Row) (Record, error) {
	var r Record
	var ready *time.Time
	err := row.Scan(&r.RequestID, &r.Owner, &r.Team, &r.Hostname, &r.Role, &r.Tier, &r.VCPU, &r.CreatedAt, &r.Active, &r.EndReason, &ready, &r.Stopped, &r.ImageRef)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	if ready != nil {
		r.ReadyAt = ready.UTC()
	}
	return r, err
}

func (p *Postgres) MarkReady(ctx context.Context, id string, at time.Time) error {
	tag, err := p.Pool.Exec(ctx, `UPDATE requests SET ready_at = COALESCE(ready_at, $2) WHERE request_id = $1`, id, at)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (p *Postgres) SetStopped(ctx context.Context, id string, stopped bool) error {
	tag, err := p.Pool.Exec(ctx, `UPDATE requests SET stopped = $2 WHERE request_id = $1`, id, stopped)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// RecordHealth upserts and returns whether health changed. The CTE reads the
// previous row from the statement snapshot, before the upsert.
func (p *Postgres) RecordHealth(ctx context.Context, h HostHealth) (bool, error) {
	var prev *bool
	err := p.Pool.QueryRow(ctx, `
		WITH prev AS (SELECT healthy FROM host_health WHERE request_id = $1)
		INSERT INTO host_health (request_id, checked_at, falcon_last_seen, siem_last_seen, healthy, reason, unhealthy_since)
		VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $5 THEN NULL ELSE $2::timestamptz END)
		ON CONFLICT (request_id) DO UPDATE SET
			checked_at = EXCLUDED.checked_at, falcon_last_seen = EXCLUDED.falcon_last_seen,
			siem_last_seen = EXCLUDED.siem_last_seen, healthy = EXCLUDED.healthy, reason = EXCLUDED.reason,
			unhealthy_since = CASE WHEN EXCLUDED.healthy THEN NULL
			                       ELSE COALESCE(host_health.unhealthy_since, EXCLUDED.checked_at) END
		RETURNING (SELECT healthy FROM prev)`,
		h.RequestID, h.CheckedAt, nullTime(h.FalconLastSeen), nullTime(h.SIEMLastSeen), h.Healthy, h.Reason).Scan(&prev)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	return (prev != nil && *prev != h.Healthy) || (prev == nil && !h.Healthy), nil
}

func (p *Postgres) Health(ctx context.Context, ids []string) (map[string]HostHealth, error) {
	rows, err := p.Pool.Query(ctx, `SELECT request_id, checked_at, falcon_last_seen, siem_last_seen, healthy, reason, unhealthy_since
		FROM host_health WHERE request_id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]HostHealth{}
	for rows.Next() {
		var h HostHealth
		var f, s, u *time.Time
		if err := rows.Scan(&h.RequestID, &h.CheckedAt, &f, &s, &h.Healthy, &h.Reason, &u); err != nil {
			return nil, err
		}
		h.CheckedAt = h.CheckedAt.UTC()
		if f != nil {
			h.FalconLastSeen = f.UTC()
		}
		if s != nil {
			h.SIEMLastSeen = s.UTC()
		}
		if u != nil {
			h.UnhealthySince = u.UTC()
		}
		out[h.RequestID] = h
	}
	return out, rows.Err()
}

func (p *Postgres) Create(ctx context.Context, r Record) error {
	return p.insert(ctx, p.Pool, r)
}

// CreateWithin serialises creations per owner with a transaction-scoped
// advisory lock, re-counts active usage, and inserts only if r still fits.
func (p *Postgres) CreateWithin(ctx context.Context, r Record, lim Limit) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('forge-quota:' || $1, 0))`, r.Owner); err != nil {
		return err
	}
	var vms, vcpu int
	if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(sum(vcpu), 0) FROM requests WHERE owner = $1 AND active`, r.Owner).Scan(&vms, &vcpu); err != nil {
		return err
	}
	if vms >= lim.MaxVMs || vcpu+r.VCPU > lim.MaxVCPU {
		return ErrOverQuota
	}
	if err := p.insert(ctx, tx, r); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func (p *Postgres) insert(ctx context.Context, db execer, r Record) error {
	_, err := db.Exec(ctx, `INSERT INTO requests (request_id, owner, team, hostname, role, tier, vcpu, created_at, image_ref)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		r.RequestID, r.Owner, r.Team, r.Hostname, r.Role, r.Tier, r.VCPU, r.CreatedAt, r.ImageRef)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "requests_active_hostname" {
		return ErrHostnameTaken
	}
	return err
}

func (p *Postgres) Get(ctx context.Context, id string) (Record, error) {
	return scanRecord(p.Pool.QueryRow(ctx, `SELECT `+recordCols+` FROM requests WHERE request_id = $1`, id))
}

func (p *Postgres) List(ctx context.Context, f Filter) ([]Record, error) {
	var where []string
	var args []any
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	if f.Owner != "" {
		where = append(where, "owner = "+arg(f.Owner))
	}
	if len(f.Teams) > 0 {
		where = append(where, "team = ANY("+arg(f.Teams)+")")
	}
	if f.ExceptTier != "" {
		where = append(where, "tier <> "+arg(f.ExceptTier))
	}
	if f.ActiveOnly {
		where = append(where, "active")
	}
	if f.ReadyOnly {
		where = append(where, "ready_at IS NOT NULL")
	}
	if f.Running {
		where = append(where, "NOT stopped")
	}
	q := `SELECT ` + recordCols + ` FROM requests`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY created_at DESC, request_id DESC LIMIT " + arg(f.limit())
	rows, err := p.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) Usage(ctx context.Context, owner string) (int, int, error) {
	var vms, vcpu int
	err := p.Pool.QueryRow(ctx, `SELECT count(*), COALESCE(sum(vcpu), 0) FROM requests WHERE owner = $1 AND active`, owner).Scan(&vms, &vcpu)
	return vms, vcpu, err
}

// ConsumeCallback is a single atomic UPDATE, so concurrent replays can't both win.
func (p *Postgres) ConsumeCallback(ctx context.Context, id, sha string) error {
	tag, err := p.Pool.Exec(ctx, `UPDATE requests SET callback_used_at = now(), callback_sha256 = $2
		WHERE request_id = $1 AND callback_used_at IS NULL`, id, sha)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var got *string
	err = p.Pool.QueryRow(ctx, `SELECT callback_sha256 FROM requests WHERE request_id = $1`, id).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if got != nil && *got == sha {
		return nil // the same callback again: idempotent retry
	}
	return ErrCallbackUsed
}

func (p *Postgres) Deactivate(ctx context.Context, id, reason string) error {
	tag, err := p.Pool.Exec(ctx, `UPDATE requests SET active = false, end_reason = $2, ended_at = now()
		WHERE request_id = $1 AND active`, id, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		_, err := p.Get(ctx, id) // already inactive is fine; unknown is not
		return err
	}
	return nil
}

func (p *Postgres) Audit(ctx context.Context, e AuditEvent) error {
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	var detail any
	if len(e.Detail) > 0 {
		detail = string(e.Detail)
	}
	_, err := p.Pool.Exec(ctx, `INSERT INTO audit_events (at, actor, action, request_id, detail) VALUES ($1, $2, $3, $4, $5::jsonb)`,
		e.At, e.Actor, e.Action, e.RequestID, detail)
	return err
}

func (p *Postgres) AuditLog(ctx context.Context, id string) ([]AuditEvent, error) {
	rows, err := p.Pool.Query(ctx, `SELECT at, actor, action, request_id, COALESCE(detail::text, '') FROM audit_events
		WHERE request_id = $1 ORDER BY at, id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		var d string
		if err := rows.Scan(&e.At, &e.Actor, &e.Action, &e.RequestID, &d); err != nil {
			return nil, err
		}
		if d != "" {
			e.Detail = []byte(d)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- image registry ------------------------------------------------------

func (p *Postgres) Latest(ctx context.Context, distro, target string) (imagereg.Image, error) {
	var i imagereg.Image
	err := p.Pool.QueryRow(ctx, `SELECT ref, distro, target, version, built_at, oscap_score::float8, oscap_evaluated,
		ssg_version, build_run_id, source_image, sbom_sha256, cve_excepted, cve_unfixed FROM images
		WHERE distro = $1 AND target = $2 AND NOT deprecated ORDER BY built_at DESC LIMIT 1`, distro, target).
		Scan(&i.Ref, &i.Distro, &i.Target, &i.Version, &i.BuiltAt, &i.OSCAPScore, &i.OSCAPEvaluated, &i.SSGVersion, &i.BuildRunID, &i.SourceImage,
			&i.SBOMSHA256, &i.CVEExcepted, &i.CVEUnfixed)
	if errors.Is(err, pgx.ErrNoRows) {
		return i, fmt.Errorf("%w: %s on %s", imagereg.ErrNoImage, distro, target)
	}
	return i, err
}

// ByRefs returns the registered images with these refs, deprecated ones
// included (a running VM's image may since have been deprecated).
func (p *Postgres) ByRefs(ctx context.Context, refs []string) (map[string]imagereg.Image, error) {
	rows, err := p.Pool.Query(ctx, `SELECT ref, distro, target, version, built_at, oscap_score::float8, oscap_evaluated,
		ssg_version, build_run_id, source_image, deprecated, sbom_sha256, cve_excepted, cve_unfixed FROM images WHERE ref = ANY($1)`, refs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]imagereg.Image{}
	for rows.Next() {
		var i imagereg.Image
		if err := rows.Scan(&i.Ref, &i.Distro, &i.Target, &i.Version, &i.BuiltAt, &i.OSCAPScore, &i.OSCAPEvaluated,
			&i.SSGVersion, &i.BuildRunID, &i.SourceImage, &i.Deprecated, &i.SBOMSHA256, &i.CVEExcepted, &i.CVEUnfixed); err != nil {
			return nil, err
		}
		i.BuiltAt = i.BuiltAt.UTC()
		out[i.Ref] = i
	}
	return out, rows.Err()
}

// ImportImage adds i unless an image with the same ref is already registered,
// and reports whether it was added. Used to load a reviewed images.yaml.
func (p *Postgres) ImportImage(ctx context.Context, i imagereg.Image) (bool, error) {
	tag, err := p.Pool.Exec(ctx, `INSERT INTO images (ref, distro, target, version, built_at, oscap_score, oscap_evaluated,
		ssg_version, build_run_id, source_image, deprecated, sbom_sha256, cve_excepted, cve_unfixed)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (ref) DO NOTHING`,
		i.Ref, i.Distro, i.Target, i.Version, i.BuiltAt, i.OSCAPScore, i.OSCAPEvaluated, i.SSGVersion, i.BuildRunID, i.SourceImage, i.Deprecated,
		i.SBOMSHA256, i.CVEExcepted, i.CVEUnfixed)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (p *Postgres) RegisterImage(ctx context.Context, i imagereg.Image) error {
	_, err := p.Pool.Exec(ctx, `INSERT INTO images (ref, distro, target, version, built_at, oscap_score, oscap_evaluated,
		ssg_version, build_run_id, source_image, sbom_sha256, cve_excepted, cve_unfixed) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		i.Ref, i.Distro, i.Target, i.Version, i.BuiltAt, i.OSCAPScore, i.OSCAPEvaluated, i.SSGVersion, i.BuildRunID, i.SourceImage,
		i.SBOMSHA256, i.CVEExcepted, i.CVEUnfixed)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("image %s already registered", i.Ref)
	}
	return err
}
