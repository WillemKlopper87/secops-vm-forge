// Package catalog holds the approved distros, targets, roles, compute profiles
// and software modules a request may reference.
package catalog

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"time"

	"sigs.k8s.io/yaml"
)

type Catalog struct {
	Version         string           `json:"version"`
	LeaseDays       []int            `json:"leaseDays"`
	Distros         []Distro         `json:"distros"`
	Targets         []Target         `json:"targets"`
	ComputeProfiles []ComputeProfile `json:"computeProfiles"`
	Roles           []Role           `json:"roles"`
	Modules         []Module         `json:"modules"`
	// ImageExceptions are CIS rules deselected in the golden image for every
	// role (e.g. bootloader password on headless cloud VMs). They are
	// removed from the tailored profile used for remediation and scanning.
	ImageExceptions []ImageException `json:"imageExceptions"`
	// ImageAdditions are rules selected on top of the upstream profile (for
	// example curated CIS Level 2 controls), with any XCCDF values they need.
	// Like exceptions, each one carries a reason, an approver and a review date.
	ImageAdditions []ImageAddition `json:"imageAdditions"`
}

// ImageAddition is an entry in the curated additions register.
type ImageAddition struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Threat      string   `json:"threat"` // the attack technique the rules counter
	RuleIDs     []string `json:"ruleIds"`
	// Values sets XCCDF variables the rules depend on, by short ID
	// (var_audit_backlog_limit -> 8192).
	Values     map[string]string `json:"values,omitempty"`
	Distros    []string          `json:"distros,omitempty"` // empty = all distros
	ApprovedBy string            `json:"approvedBy"`
	ReviewBy   string            `json:"reviewBy"` // YYYY-MM-DD
}

type ImageException struct {
	ID            string   `json:"id"`
	Description   string   `json:"description"`
	Justification string   `json:"justification"`
	RuleIDs       []string `json:"ruleIds"`
	Distros       []string `json:"distros,omitempty"` // empty = all distros
	ApprovedBy    string   `json:"approvedBy"`
	ReviewBy      string   `json:"reviewBy"` // YYYY-MM-DD; register entries expire
}

type Distro struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Family        string            `json:"family"`        // debian | rhel
	MAC           string            `json:"mac"`           // apparmor | selinux
	SSGDatastream string            `json:"ssgDatastream"` // path on the host
	OSCAPProfiles map[string]string `json:"oscapProfiles"` // upstream SSG profile IDs, keyed by Role.OSCAPBase
	// MinEvaluatedRules guards against content/CPE mismatch: if the datastream
	// does not recognise the OS, most rules come back "notapplicable" and a
	// scan would trivially "pass". Fewer evaluated rules than this fails the gate.
	MinEvaluatedRules int `json:"minEvaluatedRules"`
	// OSCAPValues sets XCCDF variables in the tailored profiles, by short ID
	// (var_network_filtering_service -> ufw). Remediation and scans both use
	// them, so the image is hardened and checked for the same choice.
	OSCAPValues map[string]string `json:"oscapValues,omitempty"`
}

// OSCAPValuePrefix turns a short variable ID into its XCCDF Value ID.
const OSCAPValuePrefix = "xccdf_org.ssgproject.content_value_"

var oscapValueKey = regexp.MustCompile(`^var_[a-z0-9_]{1,80}$`)
var oscapValueVal = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,64}$`)

// TailoredProfileID is the profile ID Forge uses for remediation and scans.
func TailoredProfileID(oscapBase string) string {
	return "xccdf_forge_profile_" + oscapBase
}

// TailoringPath is where the image bakes the tailoring file for distro+base.
func TailoringPath(distroID, oscapBase string) string {
	return "/usr/share/forge/oscap/" + TailoringFile(distroID, oscapBase)
}

func TailoringFile(distroID, oscapBase string) string {
	return distroID + "-" + oscapBase + ".xml"
}

// ImageExceptionRules returns the rule IDs deselected in images of distroID.
func (c *Catalog) ImageExceptionRules(distroID string) []string {
	var out []string
	for _, e := range c.ImageExceptions {
		if len(e.Distros) == 0 || slices.Contains(e.Distros, distroID) {
			out = append(out, e.RuleIDs...)
		}
	}
	return out
}

// ImageAdditionRules returns the rule IDs selected in images of distroID on
// top of the upstream profile.
func (c *Catalog) ImageAdditionRules(distroID string) []string {
	var out []string
	for _, a := range c.ImageAdditions {
		if len(a.Distros) == 0 || slices.Contains(a.Distros, distroID) {
			out = append(out, a.RuleIDs...)
		}
	}
	return out
}

// ImageValues returns every XCCDF variable (short ID -> value) set in images
// of distroID: the distro's oscapValues plus those of its additions. check()
// guarantees no two sources disagree.
func (c *Catalog) ImageValues(distroID string) map[string]string {
	out := map[string]string{}
	if d := c.Distro(distroID); d != nil {
		for k, v := range d.OSCAPValues {
			out[k] = v
		}
	}
	for _, a := range c.ImageAdditions {
		if len(a.Distros) == 0 || slices.Contains(a.Distros, distroID) {
			for k, v := range a.Values {
				out[k] = v
			}
		}
	}
	return out
}

// OSCAPBases returns the distinct OSCAPBase values used by roles.
func (c *Catalog) OSCAPBases() []string {
	var out []string
	for _, r := range c.Roles {
		if !slices.Contains(out, r.OSCAPBase) {
			out = append(out, r.OSCAPBase)
		}
	}
	return out
}

type Target struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Provider   string `json:"provider"` // aws | azure | vsphere
	TofuModule string `json:"tofuModule"`
}

type ComputeProfile struct {
	ID       string            `json:"id"`
	VCPU     int               `json:"vcpu"`
	MemoryGB int               `json:"memoryGB"`
	Sizes    map[string]string `json:"sizes"` // keyed by Target.Provider
}

type Role struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	HostnamePrefix string `json:"hostnamePrefix"`
	Overlay        string `json:"overlay"`
	OverlayVersion string `json:"overlayVersion"`
	OSCAPBase      string `json:"oscapBase"` // server | workstation
	// Disabled roles stay in the catalog (tailoring, docs) but can't be requested.
	Disabled           string      `json:"disabled,omitempty"` // reason, e.g. "available in Phase 4"
	StandingExceptions []Exception `json:"standingExceptions"`
}

// Exception is an entry in the Exceptions Register. RuleIDs are the OpenSCAP
// rules allowed to fail on hosts of this role because of the exception.
type Exception struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	RuleIDs     []string `json:"ruleIds"`
}

type Module struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	AnsibleRole      string   `json:"ansibleRole"`
	Version          string   `json:"version"`
	AllowedRoles     []string `json:"allowedRoles"`
	SupportedDistros []string `json:"supportedDistros"`
}

// Parse decodes and sanity-checks catalog YAML.
func Parse(data []byte) (*Catalog, error) {
	var c Catalog
	if err := yaml.UnmarshalStrict(data, &c); err != nil {
		return nil, fmt.Errorf("parse catalog: %w", err)
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Load reads a catalog file from disk.
func Load(path string) (*Catalog, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func (c *Catalog) check() error {
	for _, d := range c.Distros {
		for k, v := range d.OSCAPValues {
			if !oscapValueKey.MatchString(k) || !oscapValueVal.MatchString(v) {
				return fmt.Errorf("catalog: distro %s has an invalid oscapValues entry %q: %q", d.ID, k, v)
			}
		}
		if d.MinEvaluatedRules <= 0 {
			return fmt.Errorf("catalog: distro %s needs minEvaluatedRules > 0", d.ID)
		}
	}
	for _, e := range c.ImageExceptions {
		if e.Justification == "" || e.ApprovedBy == "" || e.ReviewBy == "" || len(e.RuleIDs) == 0 {
			return fmt.Errorf("catalog: image exception %s needs ruleIds, justification, approvedBy and reviewBy", e.ID)
		}
		if _, err := time.Parse(time.DateOnly, e.ReviewBy); err != nil {
			return fmt.Errorf("catalog: image exception %s reviewBy %q is not YYYY-MM-DD", e.ID, e.ReviewBy)
		}
		for _, d := range e.Distros {
			if c.Distro(d) == nil {
				return fmt.Errorf("catalog: image exception %s names unknown distro %s", e.ID, d)
			}
		}
	}
	if err := c.checkAdditions(); err != nil {
		return err
	}
	for _, r := range c.Roles {
		for _, d := range c.Distros {
			if _, ok := d.OSCAPProfiles[r.OSCAPBase]; !ok {
				return fmt.Errorf("catalog: distro %s has no oscap profile %q needed by role %s", d.ID, r.OSCAPBase, r.ID)
			}
		}
	}
	for _, m := range c.Modules {
		for _, r := range m.AllowedRoles {
			if c.Role(r) == nil {
				return fmt.Errorf("catalog: module %s allows unknown role %s", m.ID, r)
			}
		}
		for _, d := range m.SupportedDistros {
			if c.Distro(d) == nil {
				return fmt.Errorf("catalog: module %s supports unknown distro %s", m.ID, d)
			}
		}
	}
	for _, p := range c.ComputeProfiles {
		for _, t := range c.Targets {
			if p.Sizes[t.Provider] == "" {
				return fmt.Errorf("catalog: compute profile %s has no size for provider %s", p.ID, t.Provider)
			}
		}
	}
	return nil
}

func (c *Catalog) checkAdditions() error {
	ids := map[string]bool{}
	for _, a := range c.ImageAdditions {
		if a.ID == "" || ids[a.ID] {
			return fmt.Errorf("catalog: image addition ID %q is empty or repeated", a.ID)
		}
		ids[a.ID] = true
		if a.Threat == "" || a.ApprovedBy == "" || a.ReviewBy == "" || len(a.RuleIDs) == 0 {
			return fmt.Errorf("catalog: image addition %s needs ruleIds, threat, approvedBy and reviewBy", a.ID)
		}
		if _, err := time.Parse(time.DateOnly, a.ReviewBy); err != nil {
			return fmt.Errorf("catalog: image addition %s reviewBy %q is not YYYY-MM-DD", a.ID, a.ReviewBy)
		}
		for _, d := range a.Distros {
			if c.Distro(d) == nil {
				return fmt.Errorf("catalog: image addition %s names unknown distro %s", a.ID, d)
			}
		}
		for k, v := range a.Values {
			if !oscapValueKey.MatchString(k) || !oscapValueVal.MatchString(v) {
				return fmt.Errorf("catalog: image addition %s has an invalid values entry %q: %q", a.ID, k, v)
			}
		}
	}
	// Per distro: a rule can't be both added and excepted, and two sources
	// can't set the same variable to different values.
	for _, d := range c.Distros {
		excepted := c.ImageExceptionRules(d.ID)
		for _, r := range c.ImageAdditionRules(d.ID) {
			if slices.Contains(excepted, r) {
				return fmt.Errorf("catalog: rule %s is both an image addition and an image exception on %s", r, d.ID)
			}
		}
		seen := map[string]string{}
		for k, v := range d.OSCAPValues {
			seen[k] = v
		}
		for _, a := range c.ImageAdditions {
			if len(a.Distros) > 0 && !slices.Contains(a.Distros, d.ID) {
				continue
			}
			for k, v := range a.Values {
				if prev, ok := seen[k]; ok && prev != v {
					return fmt.Errorf("catalog: %s sets %s=%q on %s, which is already %q", a.ID, k, v, d.ID, prev)
				}
				seen[k] = v
			}
		}
	}
	return nil
}

func find[T any](items []T, id string, key func(T) string) *T {
	i := slices.IndexFunc(items, func(t T) bool { return key(t) == id })
	if i < 0 {
		return nil
	}
	return &items[i]
}

func (c *Catalog) Distro(id string) *Distro {
	return find(c.Distros, id, func(d Distro) string { return d.ID })
}
func (c *Catalog) Target(id string) *Target {
	return find(c.Targets, id, func(t Target) string { return t.ID })
}
func (c *Catalog) Role(id string) *Role {
	return find(c.Roles, id, func(r Role) string { return r.ID })
}
func (c *Catalog) Profile(id string) *ComputeProfile {
	return find(c.ComputeProfiles, id, func(p ComputeProfile) string { return p.ID })
}
func (c *Catalog) Module(id string) *Module {
	return find(c.Modules, id, func(m Module) string { return m.ID })
}
