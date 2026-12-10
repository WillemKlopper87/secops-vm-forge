package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/vaultssh"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/policy"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

// Problem is a user-facing error with an HTTP status. Both the JSON API and
// the portal render it; anything else is an internal error.
type Problem struct {
	Code     int                       `json:"-"`
	Msg      string                    `json:"error,omitempty"`
	Errors   manifest.ValidationErrors `json:"errors,omitempty"`
	Decision *policy.Decision          `json:"decision,omitempty"`
}

func (p *Problem) Error() string { return p.Msg }

func problem(code int, format string, args ...any) *Problem {
	return &Problem{Code: code, Msg: fmt.Sprintf(format, args...)}
}

type Preview struct {
	Decision policy.Decision           `json:"decision"`
	Resolved *manifest.Resolved        `json:"resolved,omitempty"`
	Errors   manifest.ValidationErrors `json:"errors,omitempty"`
	YAML     string                    `json:"yaml,omitempty"`
}

// Evaluate validates, applies policy and resolves. It never mutates state.
// Validation/policy problems are returned inside Preview (with ok=false), so
// the portal can show them next to the form.
func (s *Server) Evaluate(ctx context.Context, id Identity, spec manifest.Spec, requestID string) (p Preview, ok bool, err error) {
	if err := manifest.Validate(spec, s.Catalog); err != nil {
		if v, isV := manifest.AsValidation(err); isV {
			return Preview{Errors: v}, false, nil
		}
		return Preview{}, false, err
	}
	req := manifest.Request{
		APIVersion: manifest.APIVersion,
		Kind:       manifest.Kind,
		Metadata:   manifest.Metadata{RequestID: requestID, Owner: id.Email, Team: id.Team, CreatedAt: s.now()},
		Spec:       spec,
	}
	q := s.Quota(id.Email)
	if q.ActiveVMs, q.ActiveVCPU, err = s.Store.Usage(ctx, id.Email); err != nil {
		return Preview{}, false, err
	}
	dec, err := s.Policy.Decide(ctx, req, *s.Catalog.Profile(spec.ComputeProfile), q)
	if err != nil {
		return Preview{}, false, err
	}
	req.Metadata.ApprovalTier = dec.Tier
	res, err := manifest.Resolve(ctx, req, s.Catalog, s.Images)
	if errors.Is(err, imagereg.ErrNoImage) {
		return Preview{Decision: dec, Errors: manifest.ValidationErrors{{Field: "spec.distro", Msg: err.Error()}}}, false, nil
	}
	if err != nil {
		return Preview{}, false, err
	}
	y, err := yaml.Marshal(res)
	if err != nil {
		return Preview{}, false, err
	}
	return Preview{Decision: dec, Resolved: &res, YAML: string(y)}, dec.Allowed(), nil
}

// Submit evaluates, records and starts the provisioning workflow.
func (s *Server) Submit(ctx context.Context, id Identity, spec manifest.Spec) (string, Preview, error) {
	if !id.Has(RoleRequester) {
		return "", Preview{}, problem(http.StatusForbidden, "requester role required")
	}
	reqID := manifest.NewRequestID(s.now())
	var p Preview
	var res manifest.Resolved
	// Policy picks the tier from a usage snapshot. Tiers below security
	// review assumed the owner was within quota, so the insert re-checks that
	// atomically; if a concurrent submission used the room, re-evaluate (the
	// request then lands in security review instead of slipping through).
	for attempt := 0; ; attempt++ {
		var ok bool
		var err error
		p, ok, err = s.Evaluate(ctx, id, spec, reqID)
		if err != nil {
			return "", p, err
		}
		if !ok {
			code := http.StatusUnprocessableEntity
			if len(p.Errors) == 0 {
				code = http.StatusForbidden // denied by policy
			}
			return "", p, &Problem{Code: code, Msg: "request not accepted", Errors: p.Errors, Decision: &p.Decision}
		}
		res = *p.Resolved
		rec := store.Record{
			RequestID: reqID, Owner: id.Email, Team: id.Team, Hostname: spec.Hostname, Role: spec.Role,
			Tier: res.Metadata.ApprovalTier, VCPU: s.Catalog.Profile(spec.ComputeProfile).VCPU, CreatedAt: s.now(),
			ImageRef: res.Resolution.ImageRef,
		}
		if rec.Tier == manifest.TierSecurityReview {
			err = s.Store.Create(ctx, rec)
		} else {
			q := s.Quota(id.Email)
			err = s.Store.CreateWithin(ctx, rec, store.Limit{MaxVMs: q.MaxVMs, MaxVCPU: q.MaxVCPU})
		}
		if errors.Is(err, store.ErrOverQuota) && attempt < 3 {
			continue
		}
		if errors.Is(err, store.ErrHostnameTaken) {
			return "", p, &Problem{Code: http.StatusConflict, Msg: "hostname already in use",
				Errors: manifest.ValidationErrors{{Field: "spec.hostname", Msg: "already in use"}}}
		}
		if err != nil {
			return "", p, err
		}
		break
	}
	if err := s.Workflows.Start(ctx, res); err != nil {
		_ = s.Store.Deactivate(ctx, reqID, "workflow failed to start")
		return "", p, err
	}
	s.audit(ctx, id, "submit", reqID, map[string]any{"tier": res.Metadata.ApprovalTier, "hostname": spec.Hostname,
		"role": spec.Role, "image": res.Resolution.ImageRef, "modules": res.Resolution.Modules})
	s.Log.Info("request submitted", "request", reqID, "owner", id.Email, "tier", res.Metadata.ApprovalTier)
	return reqID, p, nil
}

// canSee: owner, SecOps, or an approver for the request's team.
func canSee(id Identity, rec store.Record) bool {
	return rec.Owner == id.Email || id.Has(RoleSecOps) || id.CanApprove(rec.Team)
}

// Visible loads a record the caller may see; others get 404 (no existence leak).
func (s *Server) Visible(ctx context.Context, id Identity, requestID string) (store.Record, error) {
	rec, err := s.Store.Get(ctx, requestID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !canSee(id, rec)) {
		return store.Record{}, problem(http.StatusNotFound, "request not found")
	}
	return rec, err
}

// List returns what the caller may see: their own requests, plus (for
// approvers) their teams' requests, plus everything for SecOps.
func (s *Server) List(ctx context.Context, id Identity, activeOnly bool) ([]store.Record, error) {
	if id.Has(RoleSecOps) {
		return s.Store.List(ctx, store.Filter{ActiveOnly: activeOnly})
	}
	mine, err := s.Store.List(ctx, store.Filter{Owner: id.Email, ActiveOnly: activeOnly})
	if err != nil || len(id.ApproverFor) == 0 {
		return mine, err
	}
	team, err := s.Store.List(ctx, store.Filter{Teams: id.ApproverFor, ActiveOnly: activeOnly})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []store.Record
	for _, r := range append(mine, team...) {
		if !seen[r.RequestID] {
			seen[r.RequestID] = true
			out = append(out, r)
		}
	}
	return out, nil
}

// PendingApprovals lists requests waiting for this caller's decision.
func (s *Server) PendingApprovals(ctx context.Context, id Identity) ([]store.Record, error) {
	if !id.Has(RoleApprover) && !id.Has(RoleSecOps) {
		return nil, nil
	}
	f := store.Filter{ExceptTier: manifest.TierAutoApproved, ActiveOnly: true, Limit: 100}
	if !id.Has(RoleSecOps) {
		f.Teams = id.ApproverFor
	}
	recs, err := s.Store.List(ctx, f)
	if err != nil {
		return nil, err
	}
	var out []store.Record
	for _, r := range recs {
		if r.Owner == id.Email || s.approvalError(id, r) != nil {
			continue
		}
		if st, err := s.Workflows.Status(ctx, r.RequestID); err == nil && st.State == workflow.StateWaiting {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Server) approvalError(id Identity, rec store.Record) *Problem {
	switch {
	case rec.Owner == id.Email:
		return problem(http.StatusForbidden, "you cannot approve your own request")
	case rec.Tier == manifest.TierAutoApproved:
		return problem(http.StatusConflict, "this request was auto-approved by policy")
	case rec.Tier == manifest.TierSecurityReview && !id.Has(RoleSecOps):
		return problem(http.StatusForbidden, "security review requires the secops role")
	case rec.Tier == manifest.TierTeamLead && !id.CanApprove(rec.Team):
		return problem(http.StatusForbidden, "you are not an approver for team %q", rec.Team)
	}
	return nil
}

func (s *Server) Decide(ctx context.Context, id Identity, requestID string, approved bool, reason string) error {
	rec, err := s.Visible(ctx, id, requestID)
	if err != nil {
		return err
	}
	if p := s.approvalError(id, rec); p != nil {
		return p
	}
	if !approved && strings.TrimSpace(reason) == "" {
		return problem(http.StatusBadRequest, "a reason is required to reject")
	}
	if err := s.Workflows.Signal(ctx, rec.RequestID, workflow.SignalApproval,
		workflow.Approval{Approved: approved, By: id.Email, Reason: reason}); err != nil {
		return err
	}
	action := "approve"
	if !approved {
		action = "reject"
	}
	s.audit(ctx, id, action, rec.RequestID, map[string]any{"reason": reason, "tier": rec.Tier})
	return nil
}

func (s *Server) QuarantineDecision(ctx context.Context, id Identity, requestID, action string) error {
	rec, err := s.Visible(ctx, id, requestID)
	if err != nil {
		return err
	}
	if !id.Has(RoleSecOps) {
		return problem(http.StatusForbidden, "secops role required")
	}
	if action != "release" && action != "destroy" {
		return problem(http.StatusBadRequest, `action must be "release" or "destroy"`)
	}
	if err := s.Workflows.Signal(ctx, rec.RequestID, workflow.SignalQuarantine,
		workflow.QuarantineDecision{Action: action, By: id.Email}); err != nil {
		return err
	}
	s.audit(ctx, id, "quarantine-"+action, rec.RequestID, nil)
	return nil
}

func (s *Server) ExtendLease(ctx context.Context, id Identity, requestID string, days int) error {
	rec, err := s.Visible(ctx, id, requestID)
	if err != nil {
		return err
	}
	if rec.Owner != id.Email && !id.Has(RoleSecOps) {
		return problem(http.StatusForbidden, "only the owner can extend a lease")
	}
	// VMs approved through security review carry ad-hoc CIS exceptions that
	// were accepted for the approved lease only: SecOps decides on more time.
	if rec.Tier == manifest.TierSecurityReview && !id.Has(RoleSecOps) {
		return problem(http.StatusForbidden, "this VM was approved with CIS exceptions; ask SecOps to extend its lease")
	}
	if days < 1 || days > workflow.MaxExtensionDay {
		return problem(http.StatusBadRequest, "days must be 1-%d", workflow.MaxExtensionDay)
	}
	err = s.Workflows.Signal(ctx, "lease-"+rec.RequestID, workflow.SignalExtend, workflow.Extension{Days: days, By: id.Email})
	if errors.Is(err, ErrWorkflowNotFound) {
		return problem(http.StatusConflict, "VM has no active lease (not handed over yet, or already decommissioned)")
	}
	if err != nil {
		return err
	}
	s.audit(ctx, id, "extend-lease", rec.RequestID, map[string]any{"days": days})
	return nil
}

// SSHSigner issues short-lived user certificates (vaultssh.Signer).
type SSHSigner interface {
	Sign(ctx context.Context, pubKey, principal string, portForwarding bool) (vaultssh.Cert, error)
}

type CertResult struct {
	vaultssh.Cert
	Host  string `json:"host,omitempty"`
	HowTo string `json:"howTo,omitempty"`
}

// IssueCert signs the caller's key for their own VM account. Owner only:
// certificates are personal, so approvers and SecOps can't mint them for others.
func (s *Server) IssueCert(ctx context.Context, id Identity, requestID, pubKey string) (CertResult, error) {
	if s.SSH == nil {
		return CertResult{}, problem(http.StatusNotImplemented, "SSH certificate issuing is not configured")
	}
	rec, err := s.Visible(ctx, id, requestID)
	if err != nil {
		return CertResult{}, err
	}
	if rec.Owner != id.Email {
		return CertResult{}, problem(http.StatusForbidden, "only the owner can get a certificate for this VM")
	}
	st, err := s.Workflows.Status(ctx, rec.RequestID)
	if err != nil {
		return CertResult{}, err
	}
	if st.State != workflow.StateReady {
		return CertResult{}, problem(http.StatusConflict, "VM is not ready (state %s)", st.State)
	}
	principal := manifest.CertPrincipal(manifest.LinuxUsername(rec.Owner), rec.RequestID)
	c, err := s.SSH.Sign(ctx, pubKey, principal, vaultssh.PortForwardingFor(rec.Role))
	if err != nil {
		if strings.Contains(err.Error(), "public key") || strings.Contains(err.Error(), "RSA") {
			return CertResult{}, problem(http.StatusBadRequest, "%s", err.Error())
		}
		return CertResult{}, err
	}
	out := CertResult{Cert: c}
	if st.VM != nil {
		out.Host = st.VM.FQDN
	}
	if st.Access != nil {
		out.HowTo = st.Access.Detail
	}
	s.audit(ctx, id, "ssh-cert", rec.RequestID, map[string]any{"principal": principal, "validBefore": c.ValidBefore})
	return out, nil
}

// audit records an event; failures are logged, never block the user action
// (the structured log line is the fallback trail).
func (s *Server) audit(ctx context.Context, id Identity, action, requestID string, detail map[string]any) {
	var d json.RawMessage
	if detail != nil {
		d, _ = json.Marshal(detail)
	}
	if err := s.Store.Audit(ctx, store.AuditEvent{At: s.now(), Actor: id.Email, Action: action, RequestID: requestID, Detail: d}); err != nil {
		s.Log.Error("audit write failed", "action", action, "request", requestID, "err", err)
	}
	s.Log.Info("audit", "actor", id.Email, "action", action, "request", requestID)
}
