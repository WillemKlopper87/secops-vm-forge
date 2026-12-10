package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
)

// contract runs the same behavioural checks against any Store.
func contract(t *testing.T, s Store, prefix string) {
	ctx := context.Background()
	t0 := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	id := func(n int) string { return fmt.Sprintf("req-%s-%d", prefix, n) }
	host := func(n int) string { return fmt.Sprintf("dev-%s-%d", prefix, n) }

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.Create(ctx, Record{RequestID: id(1), Owner: "a@x", Team: "pay", Hostname: host(1), Role: "developer", Tier: "auto-approved", VCPU: 4, CreatedAt: t0}))
	must(s.Create(ctx, Record{RequestID: id(2), Owner: "a@x", Team: "pay", Hostname: host(2), Role: "server", Tier: "team-lead-review", VCPU: 2, CreatedAt: t0.Add(time.Minute)}))
	must(s.Create(ctx, Record{RequestID: id(3), Owner: "b@x", Team: "data", Hostname: host(3), Role: "developer", Tier: "auto-approved", VCPU: 8, CreatedAt: t0.Add(2 * time.Minute), ImageRef: "ami-built-from"}))
	if r, err := s.Get(ctx, id(3)); err != nil || r.ImageRef != "ami-built-from" {
		t.Fatalf("image ref not kept: %+v %v", r, err)
	}

	if err := s.Create(ctx, Record{RequestID: id(9), Owner: "c@x", Hostname: host(1), Role: "developer", Tier: "x", VCPU: 1, CreatedAt: t0}); !errors.Is(err, ErrHostnameTaken) {
		t.Fatalf("duplicate active hostname: %v", err)
	}
	if vms, vcpu, _ := s.Usage(ctx, "a@x"); vms != 2 || vcpu != 6 {
		t.Fatalf("usage = %d/%d", vms, vcpu)
	}

	// Filters and ordering.
	got, _ := s.List(ctx, Filter{Owner: "a@x"})
	if len(got) != 2 || got[0].RequestID != id(2) {
		t.Fatalf("owner list (newest first): %+v", got)
	}
	got, _ = s.List(ctx, Filter{Teams: []string{"pay", "data"}, ExceptTier: "auto-approved"})
	if len(got) != 1 || got[0].RequestID != id(2) {
		t.Fatalf("approver queue: %+v", got)
	}

	// One callback per request, bound to its body digest, also under
	// concurrency: eight different bodies race, exactly one wins.
	var wg sync.WaitGroup
	wins := make(chan string, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := fmt.Sprintf("digest-%d", i)
			if s.ConsumeCallback(ctx, id(1), d) == nil {
				wins <- d
			}
		}()
	}
	wg.Wait()
	close(wins)
	var winner []string
	for w := range wins {
		winner = append(winner, w)
	}
	if len(winner) != 1 {
		t.Fatalf("callback accepted for %d different bodies", len(winner))
	}
	// The same body again is an idempotent retry; a different body is refused.
	if err := s.ConsumeCallback(ctx, id(1), winner[0]); err != nil {
		t.Fatalf("retry of the same callback: %v", err)
	}
	if err := s.ConsumeCallback(ctx, id(1), "digest-other"); !errors.Is(err, ErrCallbackUsed) {
		t.Fatalf("different callback after the first: %v", err)
	}
	if err := s.ConsumeCallback(ctx, "req-nope", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown callback: %v", err)
	}

	// Deactivation frees hostname and quota; idempotent.
	must(s.Deactivate(ctx, id(1), "destroyed"))
	must(s.Deactivate(ctx, id(1), "destroyed"))
	if vms, _, _ := s.Usage(ctx, "a@x"); vms != 1 {
		t.Fatalf("usage after deactivate = %d", vms)
	}
	must(s.Create(ctx, Record{RequestID: id(4), Owner: "c@x", Hostname: host(1), Role: "developer", Tier: "x", VCPU: 1, CreatedAt: t0}))
	r, _ := s.Get(ctx, id(1))
	if r.Active || r.EndReason != "destroyed" {
		t.Fatalf("record after deactivate: %+v", r)
	}
	if err := s.Deactivate(ctx, "req-nope", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deactivate unknown: %v", err)
	}

	// Audit log.
	must(s.Audit(ctx, AuditEvent{Actor: "a@x", Action: "submit", RequestID: id(2), Detail: json.RawMessage(`{"tier":"team-lead-review"}`)}))
	must(s.Audit(ctx, AuditEvent{Actor: "lead@x", Action: "approve", RequestID: id(2)}))
	log, _ := s.AuditLog(ctx, id(2))
	if len(log) != 2 || log[0].Action != "submit" || log[1].Actor != "lead@x" {
		t.Fatalf("audit log: %+v", log)
	}

	// Fleet health: only ready VMs are listed; changes are reported once.
	must(s.MarkReady(ctx, id(3), t0.Add(time.Hour)))
	must(s.MarkReady(ctx, id(3), t0.Add(5*time.Hour))) // first handover time is kept
	ready, _ := s.List(ctx, Filter{ActiveOnly: true, ReadyOnly: true})
	if len(ready) != 1 || ready[0].RequestID != id(3) || !ready[0].ReadyAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("ready list: %+v", ready)
	}
	check := func(at time.Duration, healthy, wantChanged bool) {
		t.Helper()
		reason := ""
		if !healthy {
			reason = "siem silent"
		}
		ch, err := s.RecordHealth(ctx, HostHealth{RequestID: id(3), CheckedAt: t0.Add(at), Healthy: healthy,
			FalconLastSeen: t0.Add(at - time.Minute), Reason: reason})
		must(err)
		if ch != wantChanged {
			t.Fatalf("check at %v healthy=%v: changed=%v, want %v", at, healthy, ch, wantChanged)
		}
	}
	check(2*time.Hour, true, false)  // first check healthy: nothing to report
	check(3*time.Hour, false, true)  // went unhealthy
	check(4*time.Hour, false, false) // still unhealthy: no repeat alert
	hm, _ := s.Health(ctx, []string{id(3), id(2)})
	if h := hm[id(3)]; len(hm) != 1 || h.Healthy || !h.UnhealthySince.Equal(t0.Add(3*time.Hour)) || !h.SIEMLastSeen.IsZero() ||
		!h.FalconLastSeen.Equal(t0.Add(4*time.Hour-time.Minute)) {
		t.Fatalf("health: %+v", hm)
	}
	must(s.SetStopped(ctx, id(3), true))
	if l, _ := s.List(ctx, Filter{ActiveOnly: true, ReadyOnly: true, Running: true}); len(l) != 0 {
		t.Fatalf("stopped VM must not be health-checked: %+v", l)
	}
	must(s.SetStopped(ctx, id(3), false))
	check(5*time.Hour, true, true) // recovered
	if h, _ := s.Health(ctx, []string{id(3)}); !h[id(3)].UnhealthySince.IsZero() {
		t.Fatal("unhealthySince must clear on recovery")
	}
	if _, err := s.RecordHealth(ctx, HostHealth{RequestID: "req-nope", CheckedAt: t0}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("health for unknown request: %v", err)
	}

	// Report key: set once; the same value again is fine, another is refused.
	if k, err := s.ReportKey(ctx, id(3)); err != nil || k != "" {
		t.Fatalf("report key before registration: %q %v", k, err)
	}
	must(s.SetReportKey(ctx, id(3), "aa11"))
	must(s.SetReportKey(ctx, id(3), "aa11"))
	if err := s.SetReportKey(ctx, id(3), "bb22"); !errors.Is(err, ErrReportKeySet) {
		t.Fatalf("replacing report key: %v", err)
	}
	if k, _ := s.ReportKey(ctx, id(3)); k != "aa11" {
		t.Fatalf("report key = %q", k)
	}
	if err := s.SetReportKey(ctx, "req-nope", "aa11"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("report key for unknown request: %v", err)
	}

	// Weekly compliance: change detection, drift-since kept across drift
	// scans, cleared on pass, replays of older scans refused.
	report := func(at time.Duration, result string, failed ...string) (bool, error) {
		return s.RecordCompliance(ctx, HostCompliance{RequestID: id(3), ScannedAt: t0.Add(at), ReceivedAt: t0.Add(at + time.Minute),
			Result: result, Percent: 97.5, Passed: 39, Evaluated: 40, Excepted: 2, Failed: failed})
	}
	if ch, err := report(0, "pass"); err != nil || ch {
		t.Fatalf("first pass: changed=%v err=%v", ch, err)
	}
	if ch, err := report(7*24*time.Hour, "drift", "rule_a"); err != nil || !ch {
		t.Fatalf("pass -> drift: changed=%v err=%v", ch, err)
	}
	if ch, err := report(14*24*time.Hour, "drift", "rule_a", "rule_b"); err != nil || ch {
		t.Fatalf("drift -> drift: changed=%v err=%v", ch, err)
	}
	c, _ := s.Compliance(ctx, []string{id(3), id(1)})
	if got := c[id(3)]; !got.DriftSince.Equal(t0.Add(7*24*time.Hour)) || len(got.Failed) != 2 || got.Excepted != 2 || len(c) != 1 {
		t.Fatalf("compliance = %+v", c)
	}
	if _, err := report(7*24*time.Hour, "pass"); !errors.Is(err, ErrStaleReport) {
		t.Fatalf("replayed older pass: %v", err)
	}
	if ch, err := report(21*24*time.Hour, "pass"); err != nil || !ch {
		t.Fatalf("drift -> pass: changed=%v err=%v", ch, err)
	}
	if c, _ := s.Compliance(ctx, []string{id(3)}); !c[id(3)].DriftSince.IsZero() || len(c[id(3)].Failed) != 0 {
		t.Fatalf("after recovery = %+v", c[id(3)])
	}
	if ch, err := s.RecordCompliance(ctx, HostCompliance{RequestID: id(2), ScannedAt: t0, Result: "drift", Failed: []string{"x"}}); err != nil || !ch {
		t.Fatalf("first report is drift: changed=%v err=%v", ch, err)
	}
	if _, err := s.RecordCompliance(ctx, HostCompliance{RequestID: "req-nope", ScannedAt: t0, Result: "pass"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("compliance for unknown request: %v", err)
	}

	// Reboot needed: since-time kept while reports keep saying so, cleared
	// when a report says no or does not say.
	yes, no := true, false
	reboot := func(at time.Duration, r *bool) HostCompliance {
		t.Helper()
		if _, err := s.RecordCompliance(ctx, HostCompliance{RequestID: id(3), ScannedAt: t0.Add(at), ReceivedAt: t0.Add(at),
			Result: "pass", RebootRequired: r}); err != nil {
			t.Fatal(err)
		}
		c, _ := s.Compliance(ctx, []string{id(3)})
		return c[id(3)]
	}
	if got := reboot(28*24*time.Hour, &yes); got.RebootRequired == nil || !*got.RebootRequired || !got.RebootRequiredSince.Equal(t0.Add(28*24*time.Hour)) {
		t.Fatalf("first reboot report = %+v", got)
	}
	if got := reboot(35*24*time.Hour, &yes); !got.RebootRequiredSince.Equal(t0.Add(28 * 24 * time.Hour)) {
		t.Fatalf("reboot still needed = %+v", got)
	}
	if got := reboot(42*24*time.Hour, &no); got.RebootRequired == nil || *got.RebootRequired || !got.RebootRequiredSince.IsZero() {
		t.Fatalf("after reboot = %+v", got)
	}
	if got := reboot(49*24*time.Hour, nil); got.RebootRequired != nil || !got.RebootRequiredSince.IsZero() {
		t.Fatalf("agent did not say = %+v", got)
	}

	// Quota re-check is atomic: 10 concurrent creations, room for exactly 2.
	var qwg sync.WaitGroup
	okCount := make(chan bool, 10)
	for i := range 10 {
		qwg.Add(1)
		go func() {
			defer qwg.Done()
			err := s.CreateWithin(ctx, Record{RequestID: fmt.Sprintf("req-%s-q%d", prefix, i), Owner: "quota@x",
				Hostname: fmt.Sprintf("dev-%s-q%d", prefix, i), Role: "developer", Tier: "auto-approved", VCPU: 4, CreatedAt: t0}, Limit{MaxVMs: 2, MaxVCPU: 16})
			if err != nil && !errors.Is(err, ErrOverQuota) {
				t.Errorf("CreateWithin: %v", err)
			}
			okCount <- err == nil
		}()
	}
	qwg.Wait()
	close(okCount)
	created := 0
	for ok := range okCount {
		if ok {
			created++
		}
	}
	if vms, _, _ := s.Usage(ctx, "quota@x"); created != 2 || vms != 2 {
		t.Fatalf("concurrent quota: %d created, %d active; want 2", created, vms)
	}
	if err := s.CreateWithin(ctx, Record{RequestID: "req-" + prefix + "-qcpu", Owner: "cpu@x", Hostname: "dev-" + prefix + "-qcpu",
		Role: "developer", Tier: "x", VCPU: 32, CreatedAt: t0}, Limit{MaxVMs: 3, MaxVCPU: 16}); !errors.Is(err, ErrOverQuota) {
		t.Fatalf("vCPU limit not enforced: %v", err)
	}

	// Catalog requests.
	c1, err := s.CreateCatalogRequest(ctx, CatalogRequest{Requester: "a@x", Team: "pay", ToolName: "Terraform", ModuleID: "terraform-19",
		Version: "1.9.8", Homepage: "https://www.terraform.io", Roles: []string{"developer"}, Justification: "infra labs"})
	must(err)
	c2, err := s.CreateCatalogRequest(ctx, CatalogRequest{Requester: "b@x", ToolName: "jq", ModuleID: "jq-17", Version: "1.7.1",
		Homepage: "https://jqlang.github.io", Roles: []string{"developer", "server"}, Justification: "json"})
	must(err)
	if mine, _ := s.ListCatalogRequests(ctx, "a@x"); len(mine) != 1 || mine[0].ID != c1 || mine[0].Status != "open" {
		t.Fatalf("own catalog requests: %+v", mine)
	}
	if all, _ := s.ListCatalogRequests(ctx, ""); len(all) != 2 || all[0].ID != c2 {
		t.Fatalf("all catalog requests (newest first): %+v", all)
	}
	must(s.UpdateCatalogRequest(ctx, c1, "scaffolded", "https://git/pr/1", "draft PR", "maint@x"))
	if c, _ := s.GetCatalogRequest(ctx, c1); c.Status != "scaffolded" || c.PRURL != "https://git/pr/1" || c.DecidedBy != "maint@x" || len(c.Roles) != 1 {
		t.Fatalf("updated catalog request: %+v", c)
	}
	if err := s.UpdateCatalogRequest(ctx, 99999, "added", "", "", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update unknown: %v", err)
	}
}

func TestMemoryContract(t *testing.T) { contract(t, NewMemory(), "mem") }

// Set FORGE_TEST_DATABASE_URL (a throwaway database) to run against Postgres.
func TestPostgresContract(t *testing.T) {
	url := os.Getenv("FORGE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("FORGE_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	p, err := OpenPostgres(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := p.Pool.Exec(ctx, `DROP TABLE IF EXISTS api_tokens, user_sessions, users, catalog_requests, host_compliance, host_health, audit_events, images, requests, schema_migrations`); err != nil {
		t.Fatal(err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("second migrate must be a no-op: %v", err)
	}
	contract(t, p, "pg")
	userContract(t, p)

	img := imagereg.Image{Distro: "rocky-9", Target: "aws-eu-west-1", Ref: "ami-1", Version: "1", BuiltAt: time.Now().Add(-time.Hour), OSCAPScore: 99.1}
	if err := p.RegisterImage(ctx, img); err != nil {
		t.Fatal(err)
	}
	img2 := img
	img2.Ref, img2.BuiltAt = "ami-2", time.Now()
	p.RegisterImage(ctx, img2)
	if err := p.RegisterImage(ctx, img2); err == nil {
		t.Fatal("duplicate image accepted")
	}
	// Import skips refs already registered and keeps the existing row.
	if added, err := p.ImportImage(ctx, img2); err != nil || added {
		t.Fatalf("import of an existing ref: added=%v err=%v", added, err)
	}
	img3 := img
	img3.Ref, img3.BuiltAt = "ami-3", time.Now().Add(-2*time.Hour)
	if added, err := p.ImportImage(ctx, img3); err != nil || !added {
		t.Fatalf("import of a new ref: added=%v err=%v", added, err)
	}
	if got, err := p.Latest(ctx, "rocky-9", "aws-eu-west-1"); err != nil || got.Ref != "ami-2" || got.OSCAPScore != 99.1 {
		t.Fatalf("latest = %+v %v", got, err)
	}
	if got, err := p.ByRefs(ctx, []string{"ami-1", "ami-3", "ami-nope"}); err != nil || len(got) != 2 || got["ami-1"].Version != "1" {
		t.Fatalf("by refs = %+v %v", got, err)
	}
	if _, err := p.Latest(ctx, "ubuntu-24.04", "aws-eu-west-1"); !errors.Is(err, imagereg.ErrNoImage) {
		t.Fatalf("missing image: %v", err)
	}
}
