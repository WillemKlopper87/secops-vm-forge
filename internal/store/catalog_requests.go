package store

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// CatalogRequest is a user's request to add a tool to the catalog.
type CatalogRequest struct {
	ID            int64     `json:"id"`
	Requester     string    `json:"requester"`
	Team          string    `json:"team"`
	ToolName      string    `json:"toolName"`
	ModuleID      string    `json:"moduleId"`
	Version       string    `json:"version"`
	Homepage      string    `json:"homepage"`
	Roles         []string  `json:"roles"`
	Justification string    `json:"justification"`
	Status        string    `json:"status"` // open | scaffolded | added | rejected
	PRURL         string    `json:"prUrl,omitempty"`
	DecidedBy     string    `json:"decidedBy,omitempty"`
	Note          string    `json:"note,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
}

// CatalogRequests is implemented by Memory and Postgres.
type CatalogRequests interface {
	CreateCatalogRequest(ctx context.Context, c CatalogRequest) (int64, error)
	GetCatalogRequest(ctx context.Context, id int64) (CatalogRequest, error)
	// ListCatalogRequests: requester "" = everyone's; newest first.
	ListCatalogRequests(ctx context.Context, requester string) ([]CatalogRequest, error)
	UpdateCatalogRequest(ctx context.Context, id int64, status, prURL, note, by string) error
}

// ---- Memory ----------------------------------------------------------------

func (m *Memory) CreateCatalogRequest(_ context.Context, c CatalogRequest) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.catSeq++
	c.ID, c.Status = m.catSeq, "open"
	c.CreatedAt = time.Now().UTC()
	c.UpdatedAt = c.CreatedAt
	if m.catalog == nil {
		m.catalog = map[int64]CatalogRequest{}
	}
	m.catalog[c.ID] = c
	return c.ID, nil
}

func (m *Memory) GetCatalogRequest(_ context.Context, id int64) (CatalogRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.catalog[id]
	if !ok {
		return c, ErrNotFound
	}
	return c, nil
}

func (m *Memory) ListCatalogRequests(_ context.Context, requester string) ([]CatalogRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []CatalogRequest
	for _, c := range m.catalog {
		if requester == "" || c.Requester == requester {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

func (m *Memory) UpdateCatalogRequest(_ context.Context, id int64, status, prURL, note, by string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.catalog[id]
	if !ok {
		return ErrNotFound
	}
	c.Status, c.PRURL, c.Note, c.DecidedBy, c.UpdatedAt = status, prURL, note, by, time.Now().UTC()
	m.catalog[id] = c
	return nil
}

// ---- Postgres ----------------------------------------------------------------

const catCols = `id, requester, team, tool_name, module_id, version, homepage, roles, justification, status, pr_url, decided_by, note, created_at, updated_at`

func scanCat(row pgx.Row) (CatalogRequest, error) {
	var c CatalogRequest
	err := row.Scan(&c.ID, &c.Requester, &c.Team, &c.ToolName, &c.ModuleID, &c.Version, &c.Homepage, &c.Roles,
		&c.Justification, &c.Status, &c.PRURL, &c.DecidedBy, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

func (p *Postgres) CreateCatalogRequest(ctx context.Context, c CatalogRequest) (int64, error) {
	var id int64
	err := p.Pool.QueryRow(ctx, `INSERT INTO catalog_requests (requester, team, tool_name, module_id, version, homepage, roles, justification)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		c.Requester, c.Team, c.ToolName, c.ModuleID, c.Version, c.Homepage, c.Roles, c.Justification).Scan(&id)
	return id, err
}

func (p *Postgres) GetCatalogRequest(ctx context.Context, id int64) (CatalogRequest, error) {
	return scanCat(p.Pool.QueryRow(ctx, `SELECT `+catCols+` FROM catalog_requests WHERE id = $1`, id))
}

func (p *Postgres) ListCatalogRequests(ctx context.Context, requester string) ([]CatalogRequest, error) {
	rows, err := p.Pool.Query(ctx, `SELECT `+catCols+` FROM catalog_requests
		WHERE $1 = '' OR requester = $1 ORDER BY id DESC LIMIT 500`, requester)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CatalogRequest
	for rows.Next() {
		c, err := scanCat(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *Postgres) UpdateCatalogRequest(ctx context.Context, id int64, status, prURL, note, by string) error {
	tag, err := p.Pool.Exec(ctx, `UPDATE catalog_requests SET status = $2, pr_url = $3, note = $4, decided_by = $5, updated_at = now()
		WHERE id = $1`, id, status, prURL, note, by)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
