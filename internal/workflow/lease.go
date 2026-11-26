package workflow

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
)

const SignalExtend = "extend-lease"

type LeaseInput struct {
	Resolved  manifest.Resolved
	VM        activities.VMInfo
	AID       string
	ExpiresAt time.Time
	Stopped   bool // true when continuing during the grace period
}

type Extension struct {
	Days int    `json:"days"`
	By   string `json:"by"`
}

var (
	ReminderOffsets = []time.Duration{14 * 24 * time.Hour, 3 * 24 * time.Hour}
	GracePeriod     = 7 * 24 * time.Hour
	MaxExtensionDay = 180
)

// Lease reminds the owner before expiry, stops the VM at expiry, and destroys
// it after a grace period unless extended. Extensions continue-as-new so
// history stays small for VMs that live for years.
// forge-api only lets owners extend VMs approved below security review
// (SecOps extends those), and nextExpiry caps how far ahead any lease reaches.
func Lease(ctx workflow.Context, in LeaseInput) error {
	var a *activities.Activities
	actx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 5},
	})
	r := in.Resolved
	extend := workflow.GetSignalChannel(ctx, SignalExtend)

	// waitUntil sleeps until t; returns an extension if one arrives first.
	waitUntil := func(t time.Time) *Extension {
		d := t.Sub(workflow.Now(ctx))
		if d <= 0 {
			return nil
		}
		tctx, cancel := workflow.WithCancel(ctx)
		defer cancel()
		var ext *Extension
		sel := workflow.NewSelector(ctx)
		sel.AddReceive(extend, func(c workflow.ReceiveChannel, _ bool) {
			var e Extension
			c.Receive(ctx, &e)
			ext = &e
		})
		sel.AddFuture(workflow.NewTimer(tctx, d), func(workflow.Future) {})
		sel.Select(ctx)
		return ext
	}
	extended := func(e *Extension) error {
		days := min(max(e.Days, 1), MaxExtensionDay)
		next := in
		if in.Stopped {
			if err := workflow.ExecuteActivity(actx, a.StartVM, r, in.VM).Get(ctx, nil); err != nil {
				return err
			}
			_ = workflow.ExecuteActivity(actx, a.SetStopped, r.Metadata.RequestID, false).Get(ctx, nil)
			next.Stopped = false
		}
		next.ExpiresAt = nextExpiry(in.ExpiresAt, workflow.Now(ctx), days, r.Spec.LeaseDays)
		_ = workflow.ExecuteActivity(actx, a.NotifyOwner, r, "Lease extended: "+r.Spec.Hostname,
			fmt.Sprintf("Extended by %d days by %s; new expiry %s", days, e.By, next.ExpiresAt.Format("2006-01-02"))).Get(ctx, nil)
		return workflow.NewContinueAsNewError(ctx, Lease, next)
	}

	if !in.Stopped {
		for _, off := range ReminderOffsets {
			if e := waitUntil(in.ExpiresAt.Add(-off)); e != nil {
				return extended(e)
			}
			if workflow.Now(ctx).Before(in.ExpiresAt) {
				_ = workflow.ExecuteActivity(actx, a.NotifyOwner, r, "Lease expiring: "+r.Spec.Hostname,
					fmt.Sprintf("Your VM lease ends %s. Extend it in the portal or it will be stopped.", in.ExpiresAt.Format("2006-01-02"))).Get(ctx, nil)
			}
		}
		if e := waitUntil(in.ExpiresAt); e != nil {
			return extended(e)
		}
		if err := workflow.ExecuteActivity(actx, a.StopVM, r, in.VM).Get(ctx, nil); err != nil {
			return err
		}
		_ = workflow.ExecuteActivity(actx, a.SetStopped, r.Metadata.RequestID, true).Get(ctx, nil)
		_ = workflow.ExecuteActivity(actx, a.NotifyOwner, r, "VM stopped: "+r.Spec.Hostname,
			fmt.Sprintf("Lease expired. The VM will be destroyed in %s unless extended.", GracePeriod)).Get(ctx, nil)
		in.Stopped = true
	}

	if e := waitUntil(in.ExpiresAt.Add(GracePeriod)); e != nil {
		return extended(e)
	}
	if err := workflow.ExecuteActivity(actx, a.Decommission, r, in.VM, in.AID).Get(ctx, nil); err != nil {
		return err
	}
	return workflow.ExecuteActivity(actx, a.MarkInactive, r.Metadata.RequestID, "lease expired").Get(ctx, nil)
}

// newNonce is only called inside workflow.SideEffect.
func newNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// nextExpiry adds days to the lease (from now, if it already ran out) but
// never sets the expiry further ahead than the lease length that was
// approved: owners can keep renewing a VM they use, but cannot stack
// extensions into a lease nobody approved, and an abandoned VM still ends.
// It never shortens a lease.
func nextExpiry(cur, now time.Time, days, approvedDays int) time.Time {
	if approvedDays <= 0 {
		approvedDays = MaxExtensionDay
	}
	base := cur
	if now.After(base) {
		base = now
	}
	next := base.Add(time.Duration(days) * 24 * time.Hour)
	if limit := now.Add(time.Duration(approvedDays) * 24 * time.Hour); next.After(limit) {
		next = limit
	}
	if next.Before(cur) {
		next = cur
	}
	return next
}
