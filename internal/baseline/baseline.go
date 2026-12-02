// Package baseline explains the hardening baseline control by control
// (catalog/baseline.yaml) and works out, for one distro and role, whether
// each control is enforced, added, excepted or not applied. Status comes
// from the catalog's registers, so the explanation cannot drift from what
// the images enforce.
package baseline

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
)

// Enforcement says who applies a control, before the registers are consulted.
const (
	EnforceCIS      = "cis"      // CIS Level 1 remediation and scan
	EnforcePlatform = "platform" // a Forge image role
	EnforcePlanned  = "planned"  // agreed, not built
	EnforceNone     = "none"     // Level 2 control Forge does not apply
)

// Status is what the page shows for a control on one distro and role.
const (
	StatusEnforced    = "enforced"     // CIS profile applies and scans it
	StatusAdded       = "added"        // Forge additions register (curated Level 2)
	StatusPlatform    = "platform"     // Forge role applies it
	StatusException   = "exception"    // deselected by the image exceptions register
	StatusPlanned     = "planned"      // agreed, not built
	StatusNotEnforced = "not-enforced" // not applied
)

type Baseline struct {
	Version  int       `json:"version"`
	Sections []Section `json:"sections"`
}

type Section struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
	Items   []Item `json:"items"`
}

type Item struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Level is the CIS level for servers (1 or 2); 0 is a Forge control
	// with no CIS equivalent. WorkstationLevel overrides it for the
	// workstation profile.
	Level            int `json:"level"`
	WorkstationLevel int `json:"workstationLevel,omitempty"`
	// Levels overrides both for a distro (ID or family) whose benchmark
	// puts the control at a different level, such as a Level 2 control
	// that one distro's CIS profile already has at Level 1.
	Levels      map[string]int `json:"levels,omitempty"`
	Enforcement string         `json:"enforcement"`
	By          string         `json:"by,omitempty"`
	What        string         `json:"what"`
	Why         string         `json:"why"`
	// How and Check are keyed by "all", a family (debian, rhel) or a
	// distro ID; the most specific key wins.
	How     map[string]string `json:"how,omitempty"`
	Check   map[string]string `json:"check,omitempty"`
	RuleIDs []string          `json:"ruleIds,omitempty"`
	Distros []string          `json:"distros,omitempty"`
	Roles   []string          `json:"roles,omitempty"`
}

var (
	idRE   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	ruleRE = regexp.MustCompile(`^xccdf_org\.ssgproject\.content_rule_[A-Za-z0-9_-]+$`)
)

// Parse reads and checks a baseline file against the catalog it explains.
func Parse(data []byte, cat *catalog.Catalog) (*Baseline, error) {
	var b Baseline
	if err := yaml.UnmarshalStrict(data, &b); err != nil {
		return nil, fmt.Errorf("parse baseline: %w", err)
	}
	if err := b.check(cat); err != nil {
		return nil, err
	}
	return &b, nil
}

func (b *Baseline) check(cat *catalog.Catalog) error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf("baseline: "+format, a...)) }
	keys := map[string]bool{"all": true, "debian": true, "rhel": true}
	for _, d := range cat.Distros {
		keys[d.ID] = true
	}
	seen := map[string]bool{}
	explained := map[string]bool{}
	for _, s := range b.Sections {
		if !idRE.MatchString(s.ID) || s.Title == "" || len(s.Items) == 0 {
			bad("section %q needs an ID, a title and items", s.ID)
		}
		for _, it := range s.Items {
			switch {
			case !idRE.MatchString(it.ID):
				bad("item ID %q", it.ID)
			case seen[it.ID]:
				bad("duplicate item %s", it.ID)
			}
			seen[it.ID] = true
			if it.Title == "" || it.What == "" || it.Why == "" {
				bad("%s: title, what and why are required", it.ID)
			}
			if it.Level < 0 || it.Level > 2 || it.WorkstationLevel < 0 || it.WorkstationLevel > 2 {
				bad("%s: levels are 0 (Forge), 1 or 2", it.ID)
			}
			level1Somewhere := it.Level == 1 || it.WorkstationLevel == 1
			for k, l := range it.Levels {
				if !keys[k] || k == "all" {
					bad("%s: unknown levels key %q", it.ID, k)
				}
				if l < 1 || l > 2 {
					bad("%s: levels are 1 or 2", it.ID)
				}
				level1Somewhere = level1Somewhere || l == 1
			}
			switch it.Enforcement {
			case EnforceCIS:
				if !level1Somewhere {
					bad("%s: the CIS Level 1 profile cannot enforce a Level %d control", it.ID, it.Level)
				}
			case EnforcePlatform, EnforcePlanned:
				if it.By == "" {
					bad("%s: %s needs `by`", it.ID, it.Enforcement)
				}
			case EnforceNone:
			default:
				bad("%s: unknown enforcement %q", it.ID, it.Enforcement)
			}
			if it.Level == 0 && it.Enforcement != EnforcePlatform {
				bad("%s: a Forge-only control (level 0) must be platform", it.ID)
			}
			for _, m := range []map[string]string{it.How, it.Check} {
				for k := range m {
					if !keys[k] {
						bad("%s: unknown how/check key %q", it.ID, k)
					}
				}
			}
			for _, d := range it.Distros {
				if cat.Distro(d) == nil {
					bad("%s: unknown distro %q", it.ID, d)
				}
			}
			for _, r := range it.Roles {
				if cat.Role(r) == nil {
					bad("%s: unknown role %q", it.ID, r)
				}
			}
			for _, r := range it.RuleIDs {
				if !ruleRE.MatchString(r) {
					bad("%s: rule ID %q", it.ID, r)
				}
				explained[r] = true
			}
		}
	}
	// Every rule a register touches must be explained, or a new addition
	// or exception would be invisible on the page.
	var register []string
	for _, a := range cat.ImageAdditions {
		register = append(register, a.RuleIDs...)
	}
	for _, e := range cat.ImageExceptions {
		register = append(register, e.RuleIDs...)
	}
	for _, r := range cat.Roles {
		for _, e := range r.StandingExceptions {
			register = append(register, e.RuleIDs...)
		}
	}
	for _, r := range register {
		if !explained[r] {
			bad("register rule %s is not explained by any item", r)
		}
	}
	return errors.Join(errs...)
}

// View is one control as shown for a distro and role.
type View struct {
	Item
	EffectiveLevel int
	Status         string
	// Register is the addition or exception entry that decided Status.
	Register *Register
	// Relaxed lists the role's standing exceptions that let these rules fail.
	Relaxed []catalog.Exception
	HowText string
	Command string
}

// Register is the part of a register entry the page shows.
type Register struct {
	ID, Description, Reason, ApprovedBy, ReviewBy string
}

type SectionView struct {
	Section
	Views []View
}

// Summary counts controls by status for one distro and role.
type Summary struct {
	Total, Enforced, Added, Platform, Exception, Planned, NotEnforced int
}

// For works out every control's status on distro and role.
func (b *Baseline) For(cat *catalog.Catalog, distro *catalog.Distro, role *catalog.Role) ([]SectionView, Summary) {
	var out []SectionView
	var sum Summary
	for _, s := range b.Sections {
		sv := SectionView{Section: s}
		for _, it := range s.Items {
			if len(it.Distros) > 0 && !slices.Contains(it.Distros, distro.ID) {
				continue
			}
			if len(it.Roles) > 0 && !slices.Contains(it.Roles, role.ID) {
				continue
			}
			v := view(cat, it, distro, role)
			sv.Views = append(sv.Views, v)
			sum.Total++
			switch v.Status {
			case StatusEnforced:
				sum.Enforced++
			case StatusAdded:
				sum.Added++
			case StatusPlatform:
				sum.Platform++
			case StatusException:
				sum.Exception++
			case StatusPlanned:
				sum.Planned++
			default:
				sum.NotEnforced++
			}
		}
		if len(sv.Views) > 0 {
			out = append(out, sv)
		}
	}
	return out, sum
}

func view(cat *catalog.Catalog, it Item, d *catalog.Distro, r *catalog.Role) View {
	v := View{Item: it, EffectiveLevel: it.Level, HowText: pick(it.How, d), Command: pick(it.Check, d)}
	if r.OSCAPBase == "workstation" && it.WorkstationLevel != 0 {
		v.EffectiveLevel = it.WorkstationLevel
	}
	for _, k := range []string{d.ID, d.Family} {
		if l, ok := it.Levels[k]; ok {
			v.EffectiveLevel = l
			break
		}
	}
	hits := func(rules []string) bool {
		return slices.ContainsFunc(rules, func(x string) bool { return slices.Contains(it.RuleIDs, x) })
	}
	applies := func(distros []string) bool { return len(distros) == 0 || slices.Contains(distros, d.ID) }
	for _, e := range cat.ImageExceptions {
		if applies(e.Distros) && hits(e.RuleIDs) {
			v.Status = StatusException
			v.Register = &Register{e.ID, e.Description, e.Justification, e.ApprovedBy, e.ReviewBy}
		}
	}
	if v.Status == "" {
		for _, a := range cat.ImageAdditions {
			if applies(a.Distros) && hits(a.RuleIDs) {
				v.Status = StatusAdded
				v.Register = &Register{a.ID, a.Description, a.Threat, a.ApprovedBy, a.ReviewBy}
			}
		}
	}
	if v.Status == "" {
		switch it.Enforcement {
		case EnforceCIS:
			v.Status = StatusEnforced
			if v.EffectiveLevel != 1 {
				v.Status = StatusNotEnforced
			}
		case EnforcePlatform:
			v.Status = StatusPlatform
		case EnforcePlanned:
			v.Status = StatusPlanned
		default:
			v.Status = StatusNotEnforced
		}
	}
	for _, e := range r.StandingExceptions {
		if hits(e.RuleIDs) {
			v.Relaxed = append(v.Relaxed, e)
		}
	}
	return v
}

// pick returns the most specific entry: distro ID, then family, then "all".
func pick(m map[string]string, d *catalog.Distro) string {
	for _, k := range []string{d.ID, d.Family, "all"} {
		if s, ok := m[k]; ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
