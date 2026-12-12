package scaffold

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
)

const (
	catalogPath = "catalog/catalog.yaml"
	pinsPath    = "infra/ansible/provision/group_vars/all.yml"
	rolesDir    = "infra/ansible/provision/roles"
	pinsAnchor  = "\n# Default admin accounts"
)

type Options struct {
	RepoDir     string
	Planner     Planner
	Policy      Policy
	MaxAttempts int // default 3
}

type Result struct {
	Request  Request
	Plan     Plan
	Findings Findings
	Attempts int
	Written  []string // repo-relative paths
}

// Scaffold asks the planner for a plan (retrying with policy feedback),
// renders the role and adds the module to the catalog and the bundle pins.
// Nothing is written unless the plan passes policy.
func Scaffold(ctx context.Context, r Request, o Options) (Result, error) {
	res := Result{Request: r}
	if err := r.Validate(); err != nil {
		return res, err
	}
	cat, err := catalog.Load(filepath.Join(o.RepoDir, catalogPath))
	if err != nil {
		return res, err
	}
	if err := checkAgainstCatalog(r, cat); err != nil {
		return res, err
	}
	if _, err := os.Stat(filepath.Join(o.RepoDir, rolesDir, r.RoleName())); err == nil {
		return res, fmt.Errorf("role %s already exists", r.RoleName())
	}
	max := o.MaxAttempts
	if max <= 0 {
		max = 3
	}
	feedback := ""
	for res.Attempts = 1; res.Attempts <= max; res.Attempts++ {
		p, err := o.Planner.Plan(ctx, r, feedback)
		if err != nil {
			feedback = err.Error()
			continue
		}
		res.Plan, res.Findings = p, o.Policy.Check(r, p)
		if res.Findings.OK() {
			break
		}
		feedback = "- " + strings.Join(res.Findings.Errors, "\n- ")
	}
	if res.Attempts > max {
		res.Attempts = max
		if feedback == "" {
			feedback = "no plan"
		}
		return res, fmt.Errorf("no acceptable plan after %d attempts:\n%s", max, feedback)
	}
	written, err := Write(o.RepoDir, r, res.Plan, true)
	res.Written = written
	return res, err
}

func checkAgainstCatalog(r Request, cat *catalog.Catalog) error {
	if cat.Module(r.ID) != nil {
		return fmt.Errorf("catalog already has module %s", r.ID)
	}
	for _, ro := range r.AllowedRoles {
		if cat.Role(ro) == nil {
			return fmt.Errorf("unknown role %q", ro)
		}
	}
	for _, d := range r.SupportedDistros {
		if cat.Distro(d) == nil {
			return fmt.Errorf("unknown distro %q", d)
		}
	}
	return nil
}

// Write renders the role and, when addToCatalog is set, appends the module
// and its pins. Used by Scaffold and by `forge-scaffold render` (re-render a
// reviewed forge-plan.json without the model).
func Write(repo string, r Request, p Plan, addToCatalog bool) ([]string, error) {
	files, err := RoleFiles(r, p)
	if err != nil {
		return nil, err
	}
	var changes = map[string][]byte{}
	for rel, b := range files {
		changes[filepath.ToSlash(filepath.Join(rolesDir, r.RoleName(), rel))] = b
	}
	if addToCatalog {
		cb, err := os.ReadFile(filepath.Join(repo, catalogPath)) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
		if err != nil {
			return nil, err
		}
		if changes[catalogPath], err = AddToCatalog(cb, r); err != nil {
			return nil, err
		}
		pb, err := os.ReadFile(filepath.Join(repo, pinsPath)) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
		if err != nil {
			return nil, err
		}
		if changes[pinsPath], err = AddPins(pb, r, p); err != nil {
			return nil, err
		}
	}
	var written []string
	for rel, b := range changes {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil { // #nosec G301 -- non-secret output directory, world-readable by design
			return written, err
		}
		if err := os.WriteFile(full, b, 0o644); err != nil { // #nosec G306 -- non-secret output file, world-readable by design
			return written, err
		}
		written = append(written, rel)
	}
	slices.Sort(written)
	return written, nil
}

// LoadPlanFile reads a role's forge-plan.json.
func LoadPlanFile(path string) (Request, Plan, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return Request{}, Plan{}, err
	}
	var f struct {
		Request Request         `json:"request"`
		Plan    json.RawMessage `json:"plan"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return Request{}, Plan{}, err
	}
	p, err := ParsePlan(f.Plan)
	return f.Request, p, err
}

func yamlList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = q2(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func q2(s string) string { b, _ := json.Marshal(s); return string(b) }

// AddToCatalog appends the module (modules is the file's last section) and
// re-parses the result to prove the catalog is still valid.
func AddToCatalog(cb []byte, r Request) ([]byte, error) {
	if !bytes.Contains(cb, []byte("\nmodules:\n")) {
		return nil, errors.New("catalog.yaml has no modules section")
	}
	// The appended entry joins the modules list only if modules is the file's
	// last section; otherwise the strict re-parse below fails and nothing is written.
	block := fmt.Sprintf(`  - id: %s
    name: %s
    ansibleRole: %s
    version: %s
    allowedRoles: %s
    supportedDistros: %s
`, r.ID, q2(r.Name), r.RoleName(), q2(r.Version), yamlList(r.AllowedRoles), yamlList(r.SupportedDistros))
	out := append(bytes.TrimRight(cb, "\n"), '\n')
	out = append(out, []byte(block)...)
	cat, err := catalog.Parse(out)
	if err != nil {
		return nil, fmt.Errorf("catalog invalid after adding %s: %w", r.ID, err)
	}
	if m := cat.Module(r.ID); m == nil || m.Version != r.Version {
		return nil, errors.New("module not found after insertion")
	}
	return out, nil
}

// AddPins inserts the module's pins (version + one REPLACE checksum per
// download) into the bundle's group_vars, before the admin-accounts section.
func AddPins(pb []byte, r Request, p Plan) ([]byte, error) {
	i := bytes.Index(pb, []byte(pinsAnchor))
	if i < 0 {
		return nil, errors.New("pins anchor not found in provision group_vars")
	}
	sums := make([]string, len(p.Downloads))
	var src []string
	for k, d := range p.Downloads {
		sums[k] = "REPLACE"
		src = append(src, fmt.Sprintf("    #   [%d] %s", k, d.URL))
	}
	block := fmt.Sprintf("  %s:\n    version: %s\n    # sha256 from the publisher (never from the model), one per download:\n", r.ID, q2(r.Version))
	if len(src) > 0 {
		block += strings.Join(src, "\n") + "\n"
	}
	block += "    sha256: " + yamlList(sums) + "\n"
	head := bytes.TrimRight(pb[:i], "\n")
	out := append(append(append([]byte{}, head...), '\n'), []byte(block)...)
	out = append(out, pb[i:]...)

	var gv struct {
		Pins map[string]map[string]any `json:"forge_catalog_pins"`
	}
	if err := yaml.Unmarshal(out, &gv); err != nil {
		return nil, fmt.Errorf("pins invalid after adding %s: %w", r.ID, err)
	}
	got, ok := gv.Pins[r.ID]
	gotSums, _ := got["sha256"].([]any)
	if !ok || got["version"] != r.Version || len(gotSums) != len(p.Downloads) {
		return nil, errors.New("pins not found after insertion (is the new block inside forge_catalog_pins?)")
	}
	return out, nil
}

// DefaultTrustedHosts are official release hosts used by today's catalog.
// github.com is deliberately absent: anyone can publish there, so GitHub
// release URLs always get a reviewer warning.
var DefaultTrustedHosts = []string{
	"releases.hashicorp.com", "go.dev", "dl.google.com", "dl.k8s.io", "get.helm.sh", "nodejs.org",
	"download.docker.com", "static.rust-lang.org",
}

// PRBody is the review checklist posted with the generated pull request.
func PRBody(res Result) string {
	var b strings.Builder
	r, p := res.Request, res.Plan
	fmt.Fprintf(&b, "Adds catalog module **%s** (`%s` %s) for roles %s on %s.\n\n", r.Name, r.ID, r.Version,
		strings.Join(r.AllowedRoles, ", "), strings.Join(r.SupportedDistros, ", "))
	if r.RequestedBy != "" {
		fmt.Fprintf(&b, "Requested by %s", r.RequestedBy)
		if r.PortalRequestID > 0 {
			fmt.Fprintf(&b, " (portal request #%d)", r.PortalRequestID)
		}
		b.WriteString(".\n\n")
	}
	fmt.Fprintf(&b, "> %s\n\n", strings.ReplaceAll(r.Justification, "\n", " "))
	fmt.Fprintf(&b, "Plan (drafted by a local model in %d attempt(s), rendered by forge-scaffold): %s\n\n", res.Attempts, p.Summary)
	if len(p.Downloads) > 0 {
		b.WriteString("Downloads:\n")
		for i, d := range p.Downloads {
			fmt.Fprintf(&b, "- [%d] %s → `%s`\n", i, d.URL, d.Dest)
		}
		b.WriteString("\n")
	}
	if len(res.Findings.Warnings) > 0 {
		b.WriteString("**Policy warnings (review these):**\n")
		for _, w := range res.Findings.Warnings {
			fmt.Fprintf(&b, "- %s\n", w)
		}
		b.WriteString("\n")
	}
	b.WriteString(`Reviewer checklist (DevOps + Security):
- [ ] Every download URL is the vendor's official release location
- [ ] Each ` + "`sha256`" + ` REPLACE in provision/group_vars/all.yml filled from the publisher's checksum file (verify its signature where one exists)
- [ ] Allowed roles are right (no developer tooling on servers without a reason)
- [ ] Molecule passes on every catalog distro (CI runs it once checksums are filled)
- [ ] If anything is wrong, edit ` + "`forge-plan.json`" + ` and run ` + "`forge-scaffold render`" + `; never hand-edit tasks/main.yml
`)
	return b.String()
}
