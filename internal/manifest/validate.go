package manifest

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
)

// RFC 1123 label, lowercase only, 3–63 chars.
var (
	hostnameRE   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,61}[a-z0-9]$`)
	refRE        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/#:-]{0,63}$`) // ticket and cost-center references
	keyCommentRE = regexp.MustCompile(`^[A-Za-z0-9@._+-]{0,100}$`)
	ruleIDRE     = regexp.MustCompile(`^xccdf_org\.ssgproject\.content_rule_[a-z0-9_]+$`)
)

// FieldError points at the offending field so UIs can highlight it.
type FieldError struct {
	Field string `json:"field"`
	Msg   string `json:"message"`
}

func (e FieldError) Error() string { return e.Field + ": " + e.Msg }

// ValidationErrors aggregates every problem found, not just the first.
type ValidationErrors []FieldError

func (v ValidationErrors) Error() string {
	msgs := make([]string, len(v))
	for i, e := range v {
		msgs[i] = e.Error()
	}
	return strings.Join(msgs, "; ")
}

// Validate checks a Spec against the catalog. It does not check uniqueness or
// quota (those need state) and does not decide approval (that is policy).
func Validate(s Spec, c *catalog.Catalog) error {
	var errs ValidationErrors
	add := func(field, format string, args ...any) {
		errs = append(errs, FieldError{Field: field, Msg: fmt.Sprintf(format, args...)})
	}

	role := c.Role(s.Role)
	switch {
	case role == nil:
		add("spec.role", "unknown role %q", s.Role)
	case role.Disabled != "":
		add("spec.role", "role %s is not available: %s", role.ID, role.Disabled)
	}
	distro := c.Distro(s.Distro)
	if distro == nil {
		add("spec.distro", "unknown distro %q", s.Distro)
	}
	if c.Target(s.Target) == nil {
		add("spec.target", "unknown target %q", s.Target)
	}
	if c.Profile(s.ComputeProfile) == nil {
		add("spec.computeProfile", "unknown compute profile %q", s.ComputeProfile)
	}
	if !slices.Contains(c.LeaseDays, s.LeaseDays) {
		add("spec.leaseDays", "lease must be one of %v", c.LeaseDays)
	}

	switch {
	case !hostnameRE.MatchString(s.Hostname):
		add("spec.hostname", "must be 3-63 chars of lowercase letters, digits and hyphens, starting with a letter")
	case role != nil && role.HostnamePrefix != "" && !strings.HasPrefix(s.Hostname, role.HostnamePrefix):
		add("spec.hostname", "%s hosts must start with %q", role.Name, role.HostnamePrefix)
	}

	seen := map[string]bool{}
	for i, ref := range s.Modules {
		field := fmt.Sprintf("spec.modules[%d]", i)
		m := c.Module(ref.ID)
		if m == nil {
			add(field, "module %q is not in the approved catalog", ref.ID)
			continue
		}
		if seen[ref.ID] {
			add(field, "module %q listed twice", ref.ID)
		}
		seen[ref.ID] = true
		if ref.Version != "" && ref.Version != m.Version {
			add(field, "module %s is pinned to %s, got %s", m.ID, m.Version, ref.Version)
		}
		if role != nil && !slices.Contains(m.AllowedRoles, role.ID) {
			add(field, "module %s is not allowed for role %s", m.ID, role.ID)
		}
		if distro != nil && !slices.Contains(m.SupportedDistros, distro.ID) {
			add(field, "module %s does not support %s", m.ID, distro.ID)
		}
	}

	if s.SSHPublicKey != "" {
		// One key on one line, comment limited to plain characters: the key is
		// written to the VM and must not smuggle a second key or template text.
		if _, comment, _, rest, err := ssh.ParseAuthorizedKey([]byte(s.SSHPublicKey)); err != nil ||
			strings.ContainsAny(s.SSHPublicKey, "\r\n") || len(rest) != 0 || !keyCommentRE.MatchString(comment) {
			add("spec.sshPublicKey", "must be one OpenSSH public key on one line (comment: letters, digits, @ . _ + -)")
		}
	}
	if s.Role == "server" && s.TicketRef == "" {
		add("spec.ticketRef", "required for server role")
	}
	if s.TicketRef != "" && !refRE.MatchString(s.TicketRef) {
		add("spec.ticketRef", "1-64 characters: letters, digits and . _ / # : -")
	}
	if s.CostCenter != "" && !refRE.MatchString(s.CostCenter) {
		add("spec.costCenter", "1-64 characters: letters, digits and . _ / # : -")
	}
	for i, e := range s.AdHocExceptions {
		if !ruleIDRE.MatchString(e.RuleID) || len(strings.TrimSpace(e.Justification)) < 20 {
			add(fmt.Sprintf("spec.adHocExceptions[%d]", i), "needs a valid OpenSCAP ruleId and a justification of at least 20 characters")
		}
	}

	if len(errs) == 0 {
		return nil
	}
	return errs
}

// AsValidation unwraps ValidationErrors from err, if present.
func AsValidation(err error) (ValidationErrors, bool) {
	var v ValidationErrors
	ok := errors.As(err, &v)
	return v, ok
}
