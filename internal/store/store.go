// Package store keeps the API's own records: hostname uniqueness, quota usage,
// single-use callback tokens and the audit log. Workflow state lives in
// Temporal. Memory is for development and tests; Postgres is production.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"
)

var (
	ErrNotFound      = errors.New("store: not found")
	ErrHostnameTaken = errors.New("store: hostname already in use")
	ErrCallbackUsed  = errors.New("store: callback already used")
	ErrOverQuota     = errors.New("store: owner quota exceeded")
)

// Limit is the owner quota a creation must still fit in when it is written.
// Policy decided the approval tier from a usage snapshot; re-checking at
// insert time (atomically) stops concurrent submissions from both passing.
type Limit struct {
	MaxVMs, MaxVCPU int
}

type Record struct {
	RequestID string    `json:"requestId"`
	Owner     string    `json:"owner"`
	Team      string    `json:"team"`
	Hostname  string    `json:"hostname"`
	Role      string    `json:"role"`
	Tier      string    `json:"tier"`
	VCPU      int       `json:"vcpu"`
	CreatedAt time.Time `json:"createdAt"`
	Active    bool      `json:"active"`
	EndReason string    `json:"endReason,omitempty"` // why it became inactive
	ReadyAt   time.Time `json:"readyAt,omitzero"`    // handed over; health checks start
	Stopped   bool      `json:"stopped,omitempty"`   // powered off by the lease workflow
	ImageRef  string    `json:"imageRef,omitempty"`  // image the VM was built from ("" before schema v8)
}

// HostHealth is the latest fleet health check for a handed-over VM.
type HostHealth struct {
	RequestID      string    `json:"requestId"`
	CheckedAt      time.Time `json:"checkedAt"`
	FalconLastSeen time.Time `json:"falconLastSeen,omitzero"`
	SIEMLastSeen   time.Time `json:"siemLastSeen,omitzero"`
	Healthy        bool      `json:"healthy"`
	Reason         string    `json:"reason,omitempty"`
	UnhealthySince time.Time `json:"unhealthySince,omitzero"`
}

// Filter conditions are ANDed; zero values don't filter.
type Filter struct {
	Owner      string
	Teams      []string
	ExceptTier string // e.g. exclude auto-approved
	ActiveOnly bool
	ReadyOnly  bool // handed over (ReadyAt set)
	Running    bool // not stopped by the lease workflow
	Limit      int  // default 200
}

type AuditEvent struct {
	At        time.Time       `json:"at"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"` // submit, approve, reject, quarantine-release, ...
	RequestID string          `json:"requestId,omitempty"`
	Detail    json.RawMessage `json:"detail,omitempty"`
}

type Store interface {
	Create(ctx context.Context, r Record) error
	// CreateWithin creates r only if the owner's active usage plus r still
	// fits lim, checked atomically with the insert; otherwise ErrOverQuota.
	CreateWithin(ctx context.Context, r Record, lim Limit) error
	Get(ctx context.Context, requestID string) (Record, error)
	List(ctx context.Context, f Filter) ([]Record, error) // newest first
	Usage(ctx context.Context, owner string) (vms, vcpu int, err error)
	// ConsumeCallback records the first callback for a request by the SHA-256
	// of its body. The same body again (the host retrying after our error) is
	// accepted; any other body gets ErrCallbackUsed, so the evidence the
	// gates read can never be swapped after the first delivery.
	ConsumeCallback(ctx context.Context, requestID, bodySHA256 string) error
	// Deactivate frees the hostname and quota. Idempotent.
	Deactivate(ctx context.Context, requestID, reason string) error
	Audit(ctx context.Context, e AuditEvent) error
	AuditLog(ctx context.Context, requestID string) ([]AuditEvent, error)

	// MarkReady records handover; only ready, active VMs are health-checked.
	MarkReady(ctx context.Context, requestID string, at time.Time) error
	SetStopped(ctx context.Context, requestID string, stopped bool) error
	// RecordHealth stores a check and reports whether the host's health
	// changed (including a host that is unhealthy on its first check).
	RecordHealth(ctx context.Context, h HostHealth) (changed bool, err error)
	Health(ctx context.Context, requestIDs []string) (map[string]HostHealth, error)

	ComplianceStore
	UserStore
	CatalogRequests
}

func (f Filter) limit() int {
	if f.Limit <= 0 || f.Limit > 1000 {
		return 200
	}
	return f.Limit
}

func (f Filter) match(r Record) bool {
	return (f.Owner == "" || r.Owner == f.Owner) &&
		(len(f.Teams) == 0 || slices.Contains(f.Teams, r.Team)) &&
		(f.ExceptTier == "" || r.Tier != f.ExceptTier) &&
		(!f.ActiveOnly || r.Active) &&
		(!f.ReadyOnly || !r.ReadyAt.IsZero()) &&
		(!f.Running || !r.Stopped)
}

// ---- Memory ----------------------------------------------------------------

type Memory struct {
	mu         sync.Mutex
	records    map[string]Record
	callbacks  map[string]string // request ID -> callback body SHA-256
	audit      []AuditEvent
	health     map[string]HostHealth
	compliance map[string]HostCompliance
	reportKeys map[string]string // request ID -> report secret SHA-256
	accounts   *memUsers
	catalog    map[int64]CatalogRequest
	catSeq     int64
}

func NewMemory() *Memory {
	return &Memory{records: map[string]Record{}, callbacks: map[string]string{}, health: map[string]HostHealth{}}
}

func (m *Memory) MarkReady(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[id]
	if !ok {
		return ErrNotFound
	}
	if r.ReadyAt.IsZero() {
		r.ReadyAt = at.UTC()
		m.records[id] = r
	}
	return nil
}

func (m *Memory) SetStopped(_ context.Context, id string, stopped bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[id]
	if !ok {
		return ErrNotFound
	}
	r.Stopped = stopped
	m.records[id] = r
	return nil
}

func (m *Memory) RecordHealth(_ context.Context, h HostHealth) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[h.RequestID]; !ok {
		return false, ErrNotFound
	}
	prev, seen := m.health[h.RequestID]
	switch {
	case h.Healthy:
		h.UnhealthySince = time.Time{}
	case seen && !prev.Healthy:
		h.UnhealthySince = prev.UnhealthySince
	default:
		h.UnhealthySince = h.CheckedAt
	}
	m.health[h.RequestID] = h
	return (seen && prev.Healthy != h.Healthy) || (!seen && !h.Healthy), nil
}

func (m *Memory) Health(_ context.Context, ids []string) (map[string]HostHealth, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]HostHealth{}
	for _, id := range ids {
		if h, ok := m.health[id]; ok {
			out[id] = h
		}
	}
	return out, nil
}

func (m *Memory) Create(_ context.Context, r Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.createLocked(r)
}

func (m *Memory) CreateWithin(_ context.Context, r Record, lim Limit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var vms, vcpu int
	for _, x := range m.records {
		if x.Active && x.Owner == r.Owner {
			vms++
			vcpu += x.VCPU
		}
	}
	if vms >= lim.MaxVMs || vcpu+r.VCPU > lim.MaxVCPU {
		return ErrOverQuota
	}
	return m.createLocked(r)
}

func (m *Memory) createLocked(r Record) error {
	for _, x := range m.records {
		if x.Active && x.Hostname == r.Hostname {
			return ErrHostnameTaken
		}
	}
	r.Active = true
	m.records[r.RequestID] = r
	return nil
}

func (m *Memory) Get(_ context.Context, id string) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	return r, nil
}

func (m *Memory) List(_ context.Context, f Filter) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Record
	for _, r := range m.records {
		if f.match(r) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].RequestID > out[j].RequestID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if len(out) > f.limit() {
		out = out[:f.limit()]
	}
	return out, nil
}

func (m *Memory) Usage(_ context.Context, owner string) (int, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var vms, vcpu int
	for _, r := range m.records {
		if r.Active && r.Owner == owner {
			vms++
			vcpu += r.VCPU
		}
	}
	return vms, vcpu, nil
}

func (m *Memory) ConsumeCallback(_ context.Context, id, sha string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[id]; !ok {
		return ErrNotFound
	}
	if got, used := m.callbacks[id]; used {
		if got == sha {
			return nil
		}
		return ErrCallbackUsed
	}
	m.callbacks[id] = sha
	return nil
}

func (m *Memory) Deactivate(_ context.Context, id, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[id]
	if !ok {
		return ErrNotFound
	}
	if r.Active {
		r.Active, r.EndReason = false, reason
		m.records[id] = r
	}
	return nil
}

func (m *Memory) Audit(_ context.Context, e AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	m.audit = append(m.audit, e)
	return nil
}

func (m *Memory) AuditLog(_ context.Context, id string) ([]AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []AuditEvent
	for _, e := range m.audit {
		if e.RequestID == id {
			out = append(out, e)
		}
	}
	return out, nil
}
