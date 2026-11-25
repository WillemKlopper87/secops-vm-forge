package manifest

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
)

// Resolve pins every reference in a validated request and injects the
// mandatory telemetry block. The result is what gets committed and executed.
func Resolve(ctx context.Context, r Request, c *catalog.Catalog, images imagereg.Registry) (Resolved, error) {
	if err := Validate(r.Spec, c); err != nil {
		return Resolved{}, err
	}
	s := r.Spec
	role, distro, target, profile := c.Role(s.Role), c.Distro(s.Distro), c.Target(s.Target), c.Profile(s.ComputeProfile)

	img, err := images.Latest(ctx, s.Distro, s.Target)
	if err != nil {
		return Resolved{}, err
	}

	mods := make([]ResolvedModule, 0, len(s.Modules))
	for _, ref := range s.Modules {
		m := c.Module(ref.ID)
		mods = append(mods, ResolvedModule{ID: m.ID, AnsibleRole: m.AnsibleRole, Version: m.Version})
	}

	var allowFail []string
	for _, e := range role.StandingExceptions {
		allowFail = append(allowFail, e.RuleIDs...)
	}
	// Ad-hoc exceptions are only honoured because policy forces security
	// review for them; the approver sees exactly these rule IDs.
	for _, e := range s.AdHocExceptions {
		allowFail = append(allowFail, e.RuleID)
	}

	created := r.Metadata.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}

	return Resolved{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata:   r.Metadata,
		Spec:       s,
		Resolution: Resolution{
			CatalogVersion:   c.Version,
			Provider:         target.Provider,
			TofuModule:       target.TofuModule,
			ImageRef:         img.Ref,
			ImageVersion:     img.Version,
			InstanceSize:     profile.Sizes[target.Provider],
			Overlay:          role.Overlay,
			OverlayVersion:   role.OverlayVersion,
			OSCAPProfile:     catalog.TailoredProfileID(role.OSCAPBase),
			OSCAPTailoring:   catalog.TailoringPath(distro.ID, role.OSCAPBase),
			SSGDatastream:    distro.SSGDatastream,
			MinEvaluated:     distro.MinEvaluatedRules,
			LinuxUser:        LinuxUsername(r.Metadata.Owner),
			AllowedFailRules: allowFail,
			Modules:          mods,
			LeaseExpiresAt:   created.Add(time.Duration(s.LeaseDays) * 24 * time.Hour),
		},
		Telemetry: TelemetrySpec{
			Falcon: FalconSpec{
				Enabled: true, LockedByPolicy: true, GoldenImageMode: true,
				GroupingTags: FalconTags(r.Metadata, s),
			},
			SIEM: SIEMSpec{Enabled: true, LockedByPolicy: true, Transport: "tls-1.3", AuditdTamperRules: true},
		},
	}, nil
}

// Falcon sensor grouping tags allow only letters, digits, '-', '_' and '/'.
var tagUnsafe = regexp.MustCompile(`[^A-Za-z0-9_/-]+`)

func tagValue(v string) string {
	v = tagUnsafe.ReplaceAllString(v, "-")
	return strings.Trim(v, "-")
}

// FalconTags builds sanitised sensor grouping tags. The owner tag uses only
// the local part of the email, with dots replaced, e.g. forge/owner/a-van-der-merwe.
func FalconTags(m Metadata, s Spec) []string {
	owner, _, _ := strings.Cut(m.Owner, "@")
	tags := []string{
		"forge/role/" + tagValue(s.Role),
		"forge/env/" + tagValue(s.Target),
		"forge/distro/" + tagValue(s.Distro),
		"forge/req/" + tagValue(m.RequestID),
	}
	if owner != "" {
		tags = append(tags, "forge/owner/"+tagValue(owner))
	}
	return tags
}

// String is a short human label for logs.
func (r Resolved) String() string {
	return fmt.Sprintf("%s %s (%s/%s on %s)", r.Metadata.RequestID, r.Spec.Hostname, r.Spec.Distro, r.Spec.Role, r.Spec.Target)
}
