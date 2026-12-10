package store

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrReportKeySet: the request already has a different report key.
var ErrReportKeySet = errors.New("store: a different report key is already registered")

// ErrStaleReport: a compliance report no newer than the stored one (a replay
// or an out-of-order retry). The stored result is kept.
var ErrStaleReport = errors.New("store: compliance report is not newer than the stored one")

// HostCompliance is the latest weekly OpenSCAP scan a VM reported
// (forge-agent scan). Failed lists rules failing outside the Exceptions
// Register; it is empty when Result is "pass".
type HostCompliance struct {
	RequestID     string    `json:"requestId"`
	ScannedAt     time.Time `json:"scannedAt"`
	ReceivedAt    time.Time `json:"receivedAt"`
	Result        string    `json:"result"` // pass | drift
	Percent       float64   `json:"percent"`
	Passed        int       `json:"passed"`
	Evaluated     int       `json:"evaluated"`
	NotApplicable int       `json:"notApplicable"`
	Excepted      int       `json:"excepted"`
	Failed        []string  `json:"failed"`
	Reason        string    `json:"reason,omitempty"`
	DriftSince    time.Time `json:"driftSince,omitzero"` // first scan of the current drift
	// RebootRequired: updates are installed but need a reboot to take
	// effect (nil when the agent did not say). RebootRequiredSince is the
	// first scan of the current run of reports saying so.
	RebootRequired      *bool     `json:"rebootRequired,omitempty"`
	RebootRequiredSince time.Time `json:"rebootRequiredSince,omitzero"`
}

// ComplianceStore keeps the latest report per VM and the hash of the secret
// the VM reports with.
type ComplianceStore interface {
	// SetReportKey registers the SHA-256 (hex) of the VM's report secret.
	// Setting the same value again is a no-op; a different one is
	// ErrReportKeySet, so the key cannot be replaced once registered.
	SetReportKey(ctx context.Context, requestID, sha256Hex string) error
	// ReportKey returns the registered hash, or "" if none.
	ReportKey(ctx context.Context, requestID string) (string, error)
	// RecordCompliance stores c if it is newer than the stored report
	// (otherwise ErrStaleReport) and reports whether the result changed,
	// including a first report that is drift.
	RecordCompliance(ctx context.Context, c HostCompliance) (changed bool, err error)
	Compliance(ctx context.Context, requestIDs []string) (map[string]HostCompliance, error)
}

func (m *Memory) SetReportKey(_ context.Context, id, sha string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[id]; !ok {
		return ErrNotFound
	}
	if m.reportKeys == nil {
		m.reportKeys = map[string]string{}
	}
	if got, ok := m.reportKeys[id]; ok && got != sha {
		return ErrReportKeySet
	}
	m.reportKeys[id] = sha
	return nil
}

func (m *Memory) ReportKey(_ context.Context, id string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[id]; !ok {
		return "", ErrNotFound
	}
	return m.reportKeys[id], nil
}

func (m *Memory) RecordCompliance(_ context.Context, c HostCompliance) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[c.RequestID]; !ok {
		return false, ErrNotFound
	}
	if m.compliance == nil {
		m.compliance = map[string]HostCompliance{}
	}
	prev, seen := m.compliance[c.RequestID]
	if seen && !c.ScannedAt.After(prev.ScannedAt) {
		return false, ErrStaleReport
	}
	c.Failed = slices.Clone(c.Failed)
	switch {
	case c.Result != "drift":
		c.DriftSince = time.Time{}
	case seen && prev.Result == "drift":
		c.DriftSince = prev.DriftSince
	default:
		c.DriftSince = c.ScannedAt
	}
	switch {
	case c.RebootRequired == nil || !*c.RebootRequired:
		c.RebootRequiredSince = time.Time{}
	case seen && prev.RebootRequired != nil && *prev.RebootRequired:
		c.RebootRequiredSince = prev.RebootRequiredSince
	default:
		c.RebootRequiredSince = c.ScannedAt
	}
	m.compliance[c.RequestID] = c
	return (seen && prev.Result != c.Result) || (!seen && c.Result == "drift"), nil
}

func (m *Memory) Compliance(_ context.Context, ids []string) (map[string]HostCompliance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]HostCompliance{}
	for _, id := range ids {
		if c, ok := m.compliance[id]; ok {
			c.Failed = slices.Clone(c.Failed)
			out[id] = c
		}
	}
	return out, nil
}

func (p *Postgres) SetReportKey(ctx context.Context, id, sha string) error {
	tag, err := p.Pool.Exec(ctx, `UPDATE requests SET report_key_sha256 = $2
		WHERE request_id = $1 AND (report_key_sha256 IS NULL OR report_key_sha256 = $2)`, id, sha)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	if _, err := p.ReportKey(ctx, id); err != nil {
		return err
	}
	return ErrReportKeySet
}

func (p *Postgres) ReportKey(ctx context.Context, id string) (string, error) {
	var got *string
	err := p.Pool.QueryRow(ctx, `SELECT report_key_sha256 FROM requests WHERE request_id = $1`, id).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil || got == nil {
		return "", err
	}
	return *got, nil
}

// RecordCompliance upserts only a newer scan; the CTE reads the previous
// result from the statement snapshot, before the upsert.
func (p *Postgres) RecordCompliance(ctx context.Context, c HostCompliance) (bool, error) {
	failed := c.Failed
	if failed == nil {
		failed = []string{}
	}
	var prev *string
	err := p.Pool.QueryRow(ctx, `
		WITH prev AS (SELECT result FROM host_compliance WHERE request_id = $1)
		INSERT INTO host_compliance (request_id, scanned_at, received_at, result, percent, passed,
			evaluated, not_applicable, excepted, failed, reason, drift_since, reboot_required, reboot_required_since)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
			CASE WHEN $4 = 'drift' THEN $2::timestamptz END, $12::boolean,
			CASE WHEN $12::boolean THEN $2::timestamptz END)
		ON CONFLICT (request_id) DO UPDATE SET
			scanned_at = EXCLUDED.scanned_at, received_at = EXCLUDED.received_at, result = EXCLUDED.result,
			percent = EXCLUDED.percent, passed = EXCLUDED.passed, evaluated = EXCLUDED.evaluated,
			not_applicable = EXCLUDED.not_applicable, excepted = EXCLUDED.excepted,
			failed = EXCLUDED.failed, reason = EXCLUDED.reason,
			drift_since = CASE WHEN EXCLUDED.result = 'drift'
			                   THEN COALESCE(host_compliance.drift_since, EXCLUDED.scanned_at) END,
			reboot_required = EXCLUDED.reboot_required,
			reboot_required_since = CASE WHEN EXCLUDED.reboot_required
			                   THEN COALESCE(host_compliance.reboot_required_since, EXCLUDED.scanned_at) END
		WHERE host_compliance.scanned_at < EXCLUDED.scanned_at
		RETURNING (SELECT result FROM prev)`,
		c.RequestID, c.ScannedAt, c.ReceivedAt, c.Result, c.Percent, c.Passed,
		c.Evaluated, c.NotApplicable, c.Excepted, failed, c.Reason, c.RebootRequired).Scan(&prev)
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == "23503":
		return false, ErrNotFound
	case errors.Is(err, pgx.ErrNoRows): // the WHERE kept the newer stored row
		return false, ErrStaleReport
	case err != nil:
		return false, err
	}
	return (prev != nil && *prev != c.Result) || (prev == nil && c.Result == "drift"), nil
}

func (p *Postgres) Compliance(ctx context.Context, ids []string) (map[string]HostCompliance, error) {
	rows, err := p.Pool.Query(ctx, `SELECT request_id, scanned_at, received_at, result, percent, passed,
			evaluated, not_applicable, excepted, failed, reason, drift_since, reboot_required, reboot_required_since
		FROM host_compliance WHERE request_id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]HostCompliance{}
	for rows.Next() {
		var c HostCompliance
		var drift, reboot *time.Time
		if err := rows.Scan(&c.RequestID, &c.ScannedAt, &c.ReceivedAt, &c.Result, &c.Percent, &c.Passed,
			&c.Evaluated, &c.NotApplicable, &c.Excepted, &c.Failed, &c.Reason, &drift,
			&c.RebootRequired, &reboot); err != nil {
			return nil, err
		}
		c.ScannedAt, c.ReceivedAt = c.ScannedAt.UTC(), c.ReceivedAt.UTC()
		if drift != nil {
			c.DriftSince = drift.UTC()
		}
		if reboot != nil {
			c.RebootRequiredSince = reboot.UTC()
		}
		out[c.RequestID] = c
	}
	return out, rows.Err()
}
