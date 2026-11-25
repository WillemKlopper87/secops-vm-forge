// Package workflow contains the durable orchestration (Temporal workflows).
// Workflows are deterministic: all I/O happens in internal/activities.
package workflow

import (
	"fmt"
	"strings"
	"time"

	"go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/oscap"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
)

const (
	TaskQueue = "forge-provisioning"

	SignalApproval   = "approval"
	SignalCallback   = "host-callback"
	SignalQuarantine = "quarantine-decision"
	QueryStatus      = "status"
)

type Stage string

const (
	StageApproval   Stage = "approval"
	StageCommit     Stage = "commit-manifest"
	StageInfra      Stage = "opentofu-apply"
	StageOverlay    Stage = "overlay-and-callback"
	StageFalcon     Stage = "falcon-aid"
	StageSIEM       Stage = "siem-nonce"
	StageCompliance Stage = "openscap"
	StageHandover   Stage = "handover"
	StageDone       Stage = "done"
)

type State string

const (
	StateRunning     State = "running"
	StateWaiting     State = "waiting-approval"
	StateReady       State = "ready"
	StateRejected    State = "rejected"
	StateQuarantined State = "quarantined"
	StateDestroyed   State = "destroyed"
	StateFailed      State = "failed"
)

type Approval struct {
	Approved bool   `json:"approved"`
	By       string `json:"by"`
	Reason   string `json:"reason,omitempty"`
}

type QuarantineDecision struct {
	Action string `json:"action"` // "release" | "destroy"
	By     string `json:"by"`
}

type Event struct {
	At    time.Time `json:"at"`
	Stage Stage     `json:"stage"`
	Msg   string    `json:"msg"`
}

// Status is returned by the "status" query and drives the portal's pipeline view.
type Status struct {
	RequestID string                 `json:"requestId"`
	Hostname  string                 `json:"hostname"`
	Stage     Stage                  `json:"stage"`
	State     State                  `json:"state"`
	AID       string                 `json:"aid,omitempty"`
	SIEMAt    time.Time              `json:"siemIndexedAt,omitzero"`
	CIS       *oscap.Score           `json:"cis,omitempty"`
	VM        *activities.VMInfo     `json:"vm,omitempty"`
	Access    *activities.AccessInfo `json:"access,omitempty"`
	Events    []Event                `json:"events"`
}

type ProvisionInput struct {
	Resolved manifest.Resolved
}

// Timeouts are variables so tests can shorten them.
var (
	ApprovalTimeout   = 7 * 24 * time.Hour
	CallbackTimeout   = 45 * time.Minute
	QuarantineTimeout = 24 * time.Hour
	GateTimeout       = 20 * time.Minute
)

func ProvisionVM(ctx workflow.Context, in ProvisionInput) (Status, error) {
	r := in.Resolved
	st := Status{RequestID: r.Metadata.RequestID, Hostname: r.Spec.Hostname, State: StateRunning}
	if err := workflow.SetQueryHandler(ctx, QueryStatus, func() (Status, error) { return st, nil }); err != nil {
		return st, err
	}
	logf := func(format string, args ...any) {
		st.Events = append(st.Events, Event{At: workflow.Now(ctx), Stage: st.Stage, Msg: fmt.Sprintf(format, args...)})
	}
	stage := func(s Stage) { st.Stage = s }

	var a *activities.Activities
	actx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{InitialInterval: 10 * time.Second, MaximumAttempts: 3},
	})
	// Gates poll: many short attempts bounded by an overall schedule-to-close.
	gctx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout:    2 * time.Minute,
		ScheduleToCloseTimeout: GateTimeout,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval: 20 * time.Second, BackoffCoefficient: 1.5, MaximumInterval: 2 * time.Minute,
		},
	})

	// 1. Approval
	stage(StageApproval)
	if r.Metadata.ApprovalTier != manifest.TierAutoApproved {
		st.State = StateWaiting
		logf("waiting for %s", r.Metadata.ApprovalTier)
		var ap Approval
		if !receiveWithTimeout(ctx, SignalApproval, ApprovalTimeout, &ap) {
			ap = Approval{Reason: "approval window expired"}
		}
		if !ap.Approved {
			st.State = StateRejected
			logf("rejected by %q: %s", ap.By, ap.Reason)
			markInactive(ctx, actx, a, r, "rejected")
			return st, nil
		}
		st.State = StateRunning
		logf("approved by %s", ap.By)
	} else {
		logf("auto-approved by policy")
	}

	// 2. GitOps audit trail
	stage(StageCommit)
	var sha string
	if err := workflow.ExecuteActivity(actx, a.CommitManifest, r).Get(ctx, &sha); err != nil {
		return fail(&st, logf, err)
	}
	logf("committed requests/%s.yaml @ %s", r.Metadata.RequestID, short(sha))

	// 3. Infrastructure
	stage(StageInfra)
	var nonce string
	_ = workflow.SideEffect(ctx, func(workflow.Context) any { return newNonce() }).Get(&nonce)
	var vm activities.VMInfo
	if err := workflow.ExecuteActivity(actx, a.ApplyVM, activities.ApplyInput{Resolved: r, Nonce: nonce}).Get(ctx, &vm); err != nil {
		return fail(&st, logf, err)
	}
	st.VM = &vm
	logf("instance %s up from %s (%s)", vm.InstanceID, r.Resolution.ImageRef, r.Resolution.InstanceSize)

	// 4. Host bootstrap -> callback
	stage(StageOverlay)
	var cb activities.HostCallback
	if !receiveWithTimeout(ctx, SignalCallback, CallbackTimeout, &cb) {
		return quarantine(ctx, actx, a, &st, logf, r, vm, "no host callback within "+CallbackTimeout.String())
	}
	if cb.AnsibleRC != 0 {
		return quarantine(ctx, actx, a, &st, logf, r, vm, fmt.Sprintf("ansible overlay exited %d", cb.AnsibleRC))
	}
	logf("overlay %s@%s + %d catalog modules applied", r.Resolution.Overlay, r.Resolution.OverlayVersion, len(r.Resolution.Modules))

	// 5. Falcon
	stage(StageFalcon)
	var aid string
	if err := workflow.ExecuteActivity(gctx, a.VerifyFalcon, r).Get(ctx, &aid); err != nil {
		return quarantine(ctx, actx, a, &st, logf, r, vm, "falcon gate: "+err.Error())
	}
	st.AID = aid
	logf("falcon sensor registered, AID %s…, tags verified", short(aid))

	// 6. SIEM
	stage(StageSIEM)
	var at time.Time
	if err := workflow.ExecuteActivity(gctx, a.VerifySIEM, r, nonce).Get(ctx, &at); err != nil {
		return quarantine(ctx, actx, a, &st, logf, r, vm, "siem gate: "+err.Error())
	}
	st.SIEMAt = at
	logf("nonce indexed in SIEM at %s", at.Format(time.RFC3339))

	// 7. Compliance
	stage(StageCompliance)
	var score oscap.Score
	if err := workflow.ExecuteActivity(actx, a.EvaluateOSCAP, r).Get(ctx, &score); err != nil {
		return quarantine(ctx, actx, a, &st, logf, r, vm, "openscap: "+err.Error())
	}
	st.CIS = &score
	if !score.Pass {
		return quarantine(ctx, actx, a, &st, logf, r, vm,
			fmt.Sprintf("openscap: %s %s", score.Reason, strings.Join(score.Failed, ", ")))
	}
	logf("CIS L1 %.1f%% (%d documented exceptions)", score.Percent, len(score.ExceptedFails))

	// 8. Handover
	stage(StageHandover)
	var acc activities.AccessInfo
	if err := workflow.ExecuteActivity(actx, a.Handover, r, vm).Get(ctx, &acc); err != nil {
		return fail(&st, logf, err)
	}
	st.Access = &acc
	logf("access issued: %s for %s", acc.Method, acc.Principal)
	if err := workflow.ExecuteActivity(actx, a.MarkReady, r.Metadata.RequestID).Get(ctx, nil); err != nil {
		logf("warning: fleet health not enabled for this VM: %v", err)
	}

	// 9. Lease lifecycle runs on as an independent child workflow.
	cctx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
		WorkflowID:        "lease-" + r.Metadata.RequestID,
		ParentClosePolicy: enums.PARENT_CLOSE_POLICY_ABANDON,
	})
	child := workflow.ExecuteChildWorkflow(cctx, Lease, LeaseInput{Resolved: r, VM: vm, AID: aid, ExpiresAt: r.Resolution.LeaseExpiresAt})
	if err := child.GetChildWorkflowExecution().Get(ctx, nil); err != nil {
		logf("warning: lease workflow did not start: %v", err)
	}

	stage(StageDone)
	st.State = StateReady
	logf("ready and handed over")
	return st, nil
}

func quarantine(ctx workflow.Context, actx workflow.Context, a *activities.Activities, st *Status,
	logf func(string, ...any), r manifest.Resolved, vm activities.VMInfo, reason string) (Status, error) {
	st.State = StateQuarantined
	logf("QUARANTINE: %s", reason)
	if err := workflow.ExecuteActivity(actx, a.Isolate, r, vm, reason).Get(ctx, nil); err != nil {
		logf("isolate failed: %v", err)
	}
	var d QuarantineDecision
	if !receiveWithTimeout(ctx, SignalQuarantine, QuarantineTimeout, &d) {
		d = QuarantineDecision{Action: "destroy", By: "timeout"}
	}
	if d.Action == "release" {
		// An operator fixed the host by hand and takes responsibility; still no
		// access is issued automatically — they re-run handover via ops tooling.
		logf("quarantine released by %s; manual handover required", d.By)
		return *st, nil
	}
	if err := workflow.ExecuteActivity(actx, a.Decommission, r, vm, st.AID).Get(ctx, nil); err != nil {
		return fail(st, logf, err)
	}
	st.State = StateDestroyed
	logf("destroyed after quarantine (%s)", d.By)
	markInactive(ctx, actx, a, r, "destroyed after quarantine")
	return *st, nil
}

// markInactive frees the hostname and quota. Failure is logged, not fatal:
// the VM's fate is already decided.
func markInactive(ctx, actx workflow.Context, a *activities.Activities, r manifest.Resolved, reason string) {
	if err := workflow.ExecuteActivity(actx, a.MarkInactive, r.Metadata.RequestID, reason).Get(ctx, nil); err != nil {
		workflow.GetLogger(ctx).Error("mark inactive failed", "request", r.Metadata.RequestID, "err", err)
	}
}

func fail(st *Status, logf func(string, ...any), err error) (Status, error) {
	st.State = StateFailed
	logf("FAILED: %v", err)
	return *st, err
}

// receiveWithTimeout waits for one signal; false on timeout.
func receiveWithTimeout(ctx workflow.Context, signal string, d time.Duration, out any) bool {
	tctx, cancel := workflow.WithCancel(ctx)
	defer cancel()
	got := false
	sel := workflow.NewSelector(ctx)
	sel.AddReceive(workflow.GetSignalChannel(ctx, signal), func(c workflow.ReceiveChannel, _ bool) {
		c.Receive(ctx, out)
		got = true
	})
	sel.AddFuture(workflow.NewTimer(tctx, d), func(workflow.Future) {})
	sel.Select(ctx)
	return got
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
