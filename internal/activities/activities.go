// Package activities holds every side effect the provisioning workflows
// perform. Each external system sits behind a small interface so the worker
// can run against real backends or the dry-run fakes in internal/dryrun.
package activities

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"

	"github.com/WillemKlopper87/secops-vm-forge/internal/bootstrap"
	"github.com/WillemKlopper87/secops-vm-forge/internal/callbacktoken"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/falcon"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/oscap"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/siem"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

// VMInfo identifies a provisioned VM to later activities.
type VMInfo struct {
	InstanceID string `json:"instanceId"`
	PrivateIP  string `json:"privateIp"`
	FQDN       string `json:"fqdn"`
}

// HostCallback is what the VM reports at the end of bootstrap. It only
// triggers verification; gates never trust it as proof.
type HostCallback struct {
	AnsibleRC      int    `json:"ansibleRc"`
	BaselineSHA256 string `json:"baselineSha256"`
}

type AccessInfo struct {
	Method    string    `json:"method"` // e.g. "ssh-cert"
	Principal string    `json:"principal"`
	ExpiresAt time.Time `json:"expiresAt"`
	Detail    string    `json:"detail"`
	// Certificate is the signed OpenSSH user certificate (public data; useless
	// without the owner's private key). Empty when the request had no key.
	Certificate string `json:"certificate,omitempty"`
}

// ---- backend interfaces ----------------------------------------------------

type GitOps interface {
	// CommitRequest writes requests/<id>.yaml and returns the commit SHA.
	CommitRequest(ctx context.Context, r manifest.Resolved) (string, error)
}

type Provisioner interface {
	Apply(ctx context.Context, r manifest.Resolved, userData []byte) (VMInfo, error)
	Isolate(ctx context.Context, r manifest.Resolved, vm VMInfo) error // quarantine: deny all but SecOps jump host
	Release(ctx context.Context, r manifest.Resolved, vm VMInfo) error // attach normal access security group
	Stop(ctx context.Context, r manifest.Resolved, vm VMInfo) error
	Start(ctx context.Context, r manifest.Resolved, vm VMInfo) error
	Destroy(ctx context.Context, r manifest.Resolved, vm VMInfo) error
}

type Artifacts interface {
	Open(ctx context.Context, requestID, name string) (io.ReadCloser, error)
}

type AccessIssuer interface {
	Issue(ctx context.Context, r manifest.Resolved, vm VMInfo) (AccessInfo, error)
}

type Notifier interface {
	Notify(ctx context.Context, to, subject, body string) error
}

// Records is the worker's view of the API database: lifecycle markers and
// fleet health. Optional: nil when the worker has no database access.
type Records interface {
	Deactivate(ctx context.Context, requestID, reason string) error
	MarkReady(ctx context.Context, requestID string, at time.Time) error
	SetStopped(ctx context.Context, requestID string, stopped bool) error
	List(ctx context.Context, f store.Filter) ([]store.Record, error)
	RecordHealth(ctx context.Context, h store.HostHealth) (bool, error)
}

// FalconAdmin hides decommissioned hosts (Hosts:write scope, decommission only).
type FalconAdmin interface {
	Hide(ctx context.Context, aid string) error
}

// ---- activities ------------------------------------------------------------

type Config struct {
	CallbackKey     []byte        // shared with forge-api, >= 32 bytes
	CallbackBaseURL string        // https://forge.internal/api/v1/callback
	CallbackTTL     time.Duration // default 2h
	HealthWindow    time.Duration // fleet health: max silence; default 30m
	BundleURL       string
	BundleCommit    string
}

type Activities struct {
	Config      Config
	Git         GitOps
	Infra       Provisioner
	FalconGate  *falcon.Gate
	FalconAdmin FalconAdmin
	SIEM        siem.Searcher
	Artifacts   Artifacts
	Access      AccessIssuer
	Notify      Notifier
	Records     Records
}

// MarkInactive is called at terminal states (rejected, destroyed, decommissioned).
func (a *Activities) MarkInactive(ctx context.Context, requestID, reason string) error {
	if a.Records == nil {
		activity.GetLogger(ctx).Warn("no record store configured; request stays active", "request", requestID)
		return nil
	}
	return a.Records.Deactivate(ctx, requestID, reason)
}

// MarkReady starts fleet health checks for a handed-over VM.
func (a *Activities) MarkReady(ctx context.Context, requestID string) error {
	if a.Records == nil {
		return nil
	}
	return a.Records.MarkReady(ctx, requestID, time.Now().UTC())
}

// SetStopped tells fleet health that silence is expected (lease stop).
func (a *Activities) SetStopped(ctx context.Context, requestID string, stopped bool) error {
	if a.Records == nil {
		return nil
	}
	return a.Records.SetStopped(ctx, requestID, stopped)
}

func (a *Activities) CommitManifest(ctx context.Context, r manifest.Resolved) (string, error) {
	return a.Git.CommitRequest(ctx, r)
}

type ApplyInput struct {
	Resolved manifest.Resolved
	Nonce    string
}

// ApplyVM mints the callback token, renders user-data and runs OpenTofu.
// The token is created here (not in the workflow) so it never lands in history.
func (a *Activities) ApplyVM(ctx context.Context, in ApplyInput) (VMInfo, error) {
	ttl := a.Config.CallbackTTL
	if ttl == 0 {
		ttl = 2 * time.Hour
	}
	id := in.Resolved.Metadata.RequestID
	tok, err := callbacktoken.Issue(a.Config.CallbackKey, id, ttl, time.Now())
	if err != nil {
		return VMInfo{}, temporal.NewNonRetryableApplicationError("issue callback token", "config", err)
	}
	ud, err := bootstrap.Render(bootstrap.Params{
		Resolved:      in.Resolved,
		Nonce:         in.Nonce,
		CallbackURL:   a.Config.CallbackBaseURL + "/" + id,
		CallbackToken: tok,
		BundleURL:     a.Config.BundleURL,
		BundleCommit:  a.Config.BundleCommit,
	})
	if err != nil {
		return VMInfo{}, temporal.NewNonRetryableApplicationError("render user-data", "bootstrap", err)
	}
	return a.Infra.Apply(ctx, in.Resolved, ud)
}

func (a *Activities) VerifyFalcon(ctx context.Context, r manifest.Resolved) (string, error) {
	aid, err := a.FalconGate.Verify(ctx, r.Spec.Hostname, r.Telemetry.Falcon.GroupingTags)
	switch {
	case err == nil:
		return aid, nil
	case errors.Is(err, falcon.ErrDuplicateAID):
		return "", temporal.NewNonRetryableApplicationError(err.Error(), "duplicate-aid", err)
	default:
		activity.GetLogger(ctx).Info("falcon gate not ready", "err", err)
		return "", err // retried by the activity retry policy
	}
}

func (a *Activities) VerifySIEM(ctx context.Context, r manifest.Resolved, nonce string) (time.Time, error) {
	h, err := siem.Verify(ctx, a.SIEM, r.Spec.Hostname, r.Metadata.RequestID, nonce)
	if err != nil {
		return time.Time{}, err // ErrNotFound is retried
	}
	return h.IndexedAt, nil
}

func (a *Activities) EvaluateOSCAP(ctx context.Context, r manifest.Resolved) (oscap.Score, error) {
	f, err := a.Artifacts.Open(ctx, r.Metadata.RequestID, "arf.xml")
	if err != nil {
		return oscap.Score{}, fmt.Errorf("open arf: %w", err)
	}
	defer f.Close()
	s, err := oscap.Evaluate(f, r.Resolution.AllowedFailRules)
	if err != nil {
		return oscap.Score{}, temporal.NewNonRetryableApplicationError(err.Error(), "bad-arf", err)
	}
	s.RequireEvaluated(r.Resolution.MinEvaluated)
	return s, nil
}

func (a *Activities) Isolate(ctx context.Context, r manifest.Resolved, vm VMInfo, reason string) error {
	if err := a.Infra.Isolate(ctx, r, vm); err != nil {
		return err
	}
	return a.Notify.Notify(ctx, "secops", "Forge quarantine: "+r.Spec.Hostname,
		fmt.Sprintf("%s quarantined: %s", r, reason))
}

func (a *Activities) Handover(ctx context.Context, r manifest.Resolved, vm VMInfo) (AccessInfo, error) {
	if err := a.Infra.Release(ctx, r, vm); err != nil {
		return AccessInfo{}, err
	}
	acc, err := a.Access.Issue(ctx, r, vm)
	if err != nil {
		return AccessInfo{}, err
	}
	_ = a.Notify.Notify(ctx, r.Metadata.Owner, "Your VM is ready: "+r.Spec.Hostname,
		fmt.Sprintf("%s passed XDR, SIEM and CIS gates. Access: %s (%s)", vm.FQDN, acc.Method, acc.Detail))
	return acc, nil
}

func (a *Activities) NotifyOwner(ctx context.Context, r manifest.Resolved, subject, body string) error {
	return a.Notify.Notify(ctx, r.Metadata.Owner, subject, body)
}

func (a *Activities) StopVM(ctx context.Context, r manifest.Resolved, vm VMInfo) error {
	return a.Infra.Stop(ctx, r, vm)
}

func (a *Activities) StartVM(ctx context.Context, r manifest.Resolved, vm VMInfo) error {
	return a.Infra.Start(ctx, r, vm)
}

// Decommission destroys the VM and hides its sensor so it stops counting as
// "offline" in Falcon.
func (a *Activities) Decommission(ctx context.Context, r manifest.Resolved, vm VMInfo, aid string) error {
	if err := a.Infra.Destroy(ctx, r, vm); err != nil {
		return err
	}
	if aid != "" && a.FalconAdmin != nil {
		if err := a.FalconAdmin.Hide(ctx, aid); err != nil {
			return fmt.Errorf("hide falcon host: %w", err)
		}
	}
	return nil
}

// FleetReport summarises one fleet health run.
type FleetReport struct {
	Checked   int `json:"checked"`
	Unhealthy int `json:"unhealthy"`
	Changed   int `json:"changed"`
	Skipped   int `json:"skipped"` // lookup errors: health left unchanged
}

// CheckFleet verifies every running, handed-over VM still reports to Falcon
// and the SIEM within HealthWindow. Only changes notify SecOps; lookup errors
// (API outage) skip the host rather than flip it unhealthy.
func (a *Activities) CheckFleet(ctx context.Context) (FleetReport, error) {
	var rep FleetReport
	if a.Records == nil {
		return rep, nil
	}
	recs, err := a.Records.List(ctx, store.Filter{ActiveOnly: true, ReadyOnly: true, Running: true, Limit: 1000})
	if err != nil {
		return rep, err
	}
	window := a.Config.HealthWindow
	if window == 0 {
		window = 30 * time.Minute
	}
	now := time.Now().UTC()
	var mu sync.Mutex
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, rec := range recs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			h, ok := a.checkHost(ctx, rec.Hostname, now, window)
			mu.Lock()
			defer mu.Unlock()
			if !ok {
				rep.Skipped++
				return
			}
			h.RequestID = rec.RequestID
			rep.Checked++
			activity.RecordHeartbeat(ctx, rep.Checked)
			if !h.Healthy {
				rep.Unhealthy++
			}
			changed, err := a.Records.RecordHealth(ctx, h)
			if err != nil {
				activity.GetLogger(ctx).Error("record health", "request", rec.RequestID, "err", err)
				return
			}
			if changed {
				rep.Changed++
				subject, body := "Fleet health: "+rec.Hostname+" recovered", rec.RequestID+" reports to Falcon and the SIEM again."
				if !h.Healthy {
					subject = "Fleet health: " + rec.Hostname + " UNHEALTHY"
					body = fmt.Sprintf("%s (owner %s): %s. Possible agent tampering, outage or network isolation.", rec.RequestID, rec.Owner, h.Reason)
				}
				_ = a.Notify.Notify(ctx, "secops", subject, body)
			}
		}()
	}
	wg.Wait()
	return rep, nil
}

func (a *Activities) checkHost(ctx context.Context, hostname string, now time.Time, window time.Duration) (store.HostHealth, bool) {
	h := store.HostHealth{CheckedAt: now}
	var reasons []string
	devs, err := a.FalconGate.API.FindByHostname(ctx, hostname, now.Add(-window))
	switch {
	case err != nil:
		activity.GetLogger(ctx).Warn("falcon lookup failed", "host", hostname, "err", err)
		return h, false
	case len(devs) == 0:
		reasons = append(reasons, fmt.Sprintf("no Falcon check-in for %s", window))
	case len(devs) > 1:
		reasons = append(reasons, fmt.Sprintf("%d Falcon sensors share this hostname", len(devs)))
	default:
		h.FalconLastSeen = devs[0].LastSeen
	}
	last, err := a.SIEM.LastEvent(ctx, hostname, now.Add(-window))
	switch {
	case errors.Is(err, siem.ErrNotFound):
		reasons = append(reasons, fmt.Sprintf("no SIEM events for %s", window))
	case err != nil:
		activity.GetLogger(ctx).Warn("siem lookup failed", "host", hostname, "err", err)
		return h, false
	default:
		h.SIEMLastSeen = last
	}
	h.Healthy = len(reasons) == 0
	h.Reason = strings.Join(reasons, "; ")
	return h, true
}
