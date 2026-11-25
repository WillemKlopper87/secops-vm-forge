// Package manifest defines the HardenedVMRequest contract: what a user asks
// for (Spec), what the server attaches (Metadata), and the fully resolved form
// that is committed to Git and executed.
package manifest

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

const (
	APIVersion = "forge.secops.internal/v1alpha1"
	Kind       = "HardenedVMRequest"
)

// Approval tiers produced by policy.
const (
	TierAutoApproved   = "auto-approved"
	TierTeamLead       = "team-lead-review"
	TierSecurityReview = "security-review"
)

type Request struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Metadata   Metadata `json:"metadata"`
	Spec       Spec     `json:"spec"`
}

// Metadata is always set by the server. Client-supplied values are discarded.
type Metadata struct {
	RequestID    string    `json:"requestId"`
	Owner        string    `json:"owner"` // from the authenticated identity
	Team         string    `json:"team,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
	ApprovalTier string    `json:"approvalTier,omitempty"`
}

// Spec is the user-controlled part of a request.
type Spec struct {
	Hostname        string         `json:"hostname"`
	Distro          string         `json:"distro"`
	Target          string         `json:"target"`
	ComputeProfile  string         `json:"computeProfile"`
	LeaseDays       int            `json:"leaseDays"`
	Role            string         `json:"role"`
	Modules         []ModuleRef    `json:"modules,omitempty"`
	TicketRef       string         `json:"ticketRef,omitempty"`
	CostCenter      string         `json:"costCenter,omitempty"`
	SSHPublicKey    string         `json:"sshPublicKey,omitempty"`
	AdHocExceptions []ExceptionReq `json:"adHocExceptions,omitempty"`
}

type ModuleRef struct {
	ID      string `json:"id"`
	Version string `json:"version,omitempty"` // empty = catalog pin; otherwise must equal it
}

// ExceptionReq is a request for a CIS exception that is not in the role's
// standing Exceptions Register. Any ad-hoc exception forces security review.
type ExceptionReq struct {
	RuleID        string `json:"ruleId"`
	Justification string `json:"justification"`
}

// Resolved is the executable form: every reference pinned, telemetry injected.
type Resolved struct {
	APIVersion string        `json:"apiVersion"`
	Kind       string        `json:"kind"`
	Metadata   Metadata      `json:"metadata"`
	Spec       Spec          `json:"spec"`
	Resolution Resolution    `json:"resolution"`
	Telemetry  TelemetrySpec `json:"mandatorySecurityTelemetry"`
}

type Resolution struct {
	CatalogVersion string `json:"catalogVersion"`
	Provider       string `json:"provider"`
	TofuModule     string `json:"tofuModule"`
	ImageRef       string `json:"imageRef"`
	ImageVersion   string `json:"imageVersion"`
	InstanceSize   string `json:"instanceSize"`
	Overlay        string `json:"overlay"`
	OverlayVersion string `json:"overlayVersion"`
	OSCAPProfile   string `json:"oscapProfile"`   // Forge tailored profile ID
	OSCAPTailoring string `json:"oscapTailoring"` // tailoring file baked into the image
	SSGDatastream  string `json:"ssgDatastream"`
	MinEvaluated   int    `json:"minEvaluatedRules"`
	// LinuxUser is the owner's account on the VM and the only principal in
	// their SSH certificates (see LinuxUsername).
	LinuxUser        string           `json:"linuxUser"`
	AllowedFailRules []string         `json:"allowedFailRules"` // from standing + approved ad-hoc exceptions
	Modules          []ResolvedModule `json:"modules"`
	LeaseExpiresAt   time.Time        `json:"leaseExpiresAt"`
}

type ResolvedModule struct {
	ID          string `json:"id"`
	AnsibleRole string `json:"ansibleRole"`
	Version     string `json:"version"`
}

// TelemetrySpec is not user-editable; it is always enabled and locked.
type TelemetrySpec struct {
	Falcon FalconSpec `json:"crowdstrikeFalcon"`
	SIEM   SIEMSpec   `json:"siemForwarding"`
}

type FalconSpec struct {
	Enabled         bool     `json:"enabled"`
	LockedByPolicy  bool     `json:"lockedByPolicy"`
	GoldenImageMode bool     `json:"goldenImageMode"`
	GroupingTags    []string `json:"groupingTags"`
}

type SIEMSpec struct {
	Enabled           bool   `json:"enabled"`
	LockedByPolicy    bool   `json:"lockedByPolicy"`
	Transport         string `json:"transport"`
	AuditdTamperRules bool   `json:"auditdTamperRules"`
}

// NewRequestID returns a sortable, collision-resistant request ID,
// e.g. req-20261125-3fa9c1.
func NewRequestID(now time.Time) string {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return fmt.Sprintf("req-%s-%s", now.UTC().Format("20060102"), hex.EncodeToString(b[:]))
}
