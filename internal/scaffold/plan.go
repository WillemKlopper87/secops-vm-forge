// Package scaffold turns a "missing tool" request into a reviewed catalog
// module. The language model never writes Ansible: it proposes a small JSON
// Plan (packages, downloads, links, a verify command). Go validates the plan
// against policy and renders the role from a fixed template that only uses
// ansible.builtin modules. Checksums are never taken from the model: every
// download gets a REPLACE pin that a human fills from the publisher.
package scaffold

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Request is what a user asks for (exported from the portal as YAML).
type Request struct {
	ID               string   `json:"id"`      // catalog module ID, e.g. terraform-19
	Name             string   `json:"name"`    // display name
	Version          string   `json:"version"` // exact version to pin
	Homepage         string   `json:"homepage"`
	AllowedRoles     []string `json:"allowedRoles"`
	SupportedDistros []string `json:"supportedDistros"`
	Justification    string   `json:"justification"`
	RequestedBy      string   `json:"requestedBy,omitempty"`
	PortalRequestID  int64    `json:"portalRequestId,omitempty"`
}

var (
	moduleID    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	versionRE   = regexp.MustCompile(`^[0-9][0-9A-Za-z.+-]{0,40}$`)
	packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9.+_-]{0,80}$`)
	binaryName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	expectRE    = regexp.MustCompile(`^[A-Za-z0-9 .:+_v-]{1,64}$`)
)

// RoleName is the Ansible role directory for a module ID.
func (r Request) RoleName() string { return "catalog_" + strings.ReplaceAll(r.ID, "-", "_") }

func (r Request) Validate() error {
	var errs []error
	if !moduleID.MatchString(r.ID) {
		errs = append(errs, errors.New("id must be lowercase letters, digits and hyphens (2-41 chars)"))
	}
	if !versionRE.MatchString(r.Version) {
		errs = append(errs, errors.New("version must be an exact version like 1.9.8"))
	}
	if !toolName.MatchString(r.Name) {
		errs = append(errs, errors.New("name is required: 1-64 letters, digits, spaces and . + _ ( ) / -"))
	}
	if u, err := url.Parse(r.Homepage); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, errors.New("homepage must be an https URL"))
	}
	if len(r.AllowedRoles) == 0 || len(r.SupportedDistros) == 0 {
		errs = append(errs, errors.New("allowedRoles and supportedDistros are required"))
	}
	if len(strings.TrimSpace(r.Justification)) < 20 {
		errs = append(errs, errors.New("justification must be at least 20 characters"))
	}
	return errors.Join(errs...)
}

// Plan is the only thing the model produces.
type Plan struct {
	Summary  string `json:"summary"`
	Packages struct {
		Debian []string `json:"debian"`
		RHEL   []string `json:"rhel"`
	} `json:"packages"`
	Downloads []Download `json:"downloads"`
	Links     []Link     `json:"links"`
	Verify    Verify     `json:"verify"`
	Notes     []string   `json:"notes"` // uncertainties for the reviewer
}

type Download struct {
	URL     string `json:"url"`
	Extract bool   `json:"extract"` // tar.gz / tar.xz / zip unpacked into Dest
	Dest    string `json:"dest"`    // directory if Extract, else the file path
}

type Link struct {
	Src  string `json:"src"`  // inside a download Dest
	Dest string `json:"dest"` // /usr/local/bin/<name>
}

type Verify struct {
	Argv   []string `json:"argv"`   // e.g. ["terraform", "version"]
	Expect string   `json:"expect"` // substring expected in stdout, usually the version
}

// PlanSchema is passed to Ollama as the structured-output format.
var PlanSchema = map[string]any{
	"type":     "object",
	"required": []string{"summary", "packages", "downloads", "links", "verify", "notes"},
	"properties": map[string]any{
		"summary": map[string]any{"type": "string"},
		"packages": map[string]any{"type": "object", "required": []string{"debian", "rhel"}, "properties": map[string]any{
			"debian": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"rhel":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		}},
		"downloads": map[string]any{"type": "array", "items": map[string]any{"type": "object",
			"required": []string{"url", "extract", "dest"}, "properties": map[string]any{
				"url": map[string]any{"type": "string"}, "extract": map[string]any{"type": "boolean"}, "dest": map[string]any{"type": "string"},
			}}},
		"links": map[string]any{"type": "array", "items": map[string]any{"type": "object",
			"required": []string{"src", "dest"}, "properties": map[string]any{
				"src": map[string]any{"type": "string"}, "dest": map[string]any{"type": "string"},
			}}},
		"verify": map[string]any{"type": "object", "required": []string{"argv", "expect"}, "properties": map[string]any{
			"argv": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "expect": map[string]any{"type": "string"},
		}},
		"notes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
	},
}

// Policy configures what a plan may do.
type Policy struct {
	// TrustedHosts are download hosts that don't need an extra review flag
	// (official vendor release hosts or your internal mirror).
	TrustedHosts []string
}

// Paths a catalog module may never write to: security telemetry, auth and
// Forge's own control files.
var protected = []string{
	"/opt/CrowdStrike", "/etc/audit", "/etc/rsyslog", "/etc/osquery", "/etc/forge", "/etc/ssh",
	"/etc/sudoers", "/etc/pam.d", "/etc/security", "/usr/local/sbin", "/etc/systemd", "/usr/lib/systemd",
	"/var/lib/forge", "/etc/apt", "/etc/yum.repos.d", "/etc/pki",
}

var interpreters = []string{"sh", "bash", "dash", "zsh", "ksh", "busybox", "env", "python", "python3", "perl",
	"ruby", "node", "php", "lua", "awk", "curl", "wget", "sudo", "su", "xargs", "find", "nc"}

// Findings: Errors block the scaffold; Warnings go into the PR for review.
type Findings struct {
	Errors   []string `json:"errors"`
	Warnings []string `json:"warnings"`
}

func (f Findings) OK() bool { return len(f.Errors) == 0 }

func cleanAbs(p string) (string, bool) {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\n\\$`'\"*?;|&<>") {
		return "", false
	}
	c := path.Clean(p)
	return c, c == strings.TrimSuffix(p, "/")
}

func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// toolName is what a catalog request's display name may contain: it is
// written into generated YAML, so no newlines, quotes or template braces.
var toolName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .+_()/-]{0,63}$`)

// planStrings returns every string value in the plan, at any depth.
func planStrings(p Plan) []string {
	b, _ := json.Marshal(p)
	var v any
	_ = json.Unmarshal(b, &v)
	var out []string
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			out = append(out, t)
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return out
}

// Check applies policy to a plan for request r.
func (pol Policy) Check(r Request, p Plan) Findings {
	var f Findings
	errf := func(format string, a ...any) { f.Errors = append(f.Errors, fmt.Sprintf(format, a...)) }
	warnf := func(format string, a ...any) { f.Warnings = append(f.Warnings, fmt.Sprintf(format, a...)) }

	if len(p.Downloads) == 0 && len(p.Packages.Debian) == 0 && len(p.Packages.RHEL) == 0 {
		errf("plan installs nothing")
	}
	// The plan is rendered into Ansible, which templates every string it
	// reads: no plan value may carry Jinja syntax, quoted or not.
	for _, v := range planStrings(p) {
		if strings.ContainsAny(v, "{}\r\n") {
			errf("plan value %q contains template or control characters", v)
		}
	}
	for _, pkgs := range [][]string{p.Packages.Debian, p.Packages.RHEL} {
		for _, n := range pkgs {
			if !packageName.MatchString(n) {
				errf("package name %q is not a plain package name", n)
			}
		}
	}
	if len(p.Downloads) > 5 {
		errf("too many downloads (%d, max 5)", len(p.Downloads))
	}
	var destDirs []string
	for i, d := range p.Downloads {
		u, err := url.Parse(d.URL)
		switch {
		case err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil:
			errf("download %d: %q must be a plain https URL", i, d.URL)
			continue
		case u.RawQuery != "" || u.Fragment != "":
			errf("download %d: URL must not carry a query or fragment", i)
		}
		if !slices.Contains(pol.TrustedHosts, u.Hostname()) {
			warnf("download %d: host %s is not in the trusted list; confirm it is the official source", i, u.Hostname())
		}
		if !strings.Contains(d.URL, r.Version) {
			warnf("download %d: URL does not contain the pinned version %s", i, r.Version)
		}
		dest, ok := cleanAbs(d.Dest)
		if !ok {
			errf("download %d: dest %q must be a clean absolute path", i, d.Dest)
			continue
		}
		if d.Extract {
			if !under(dest, "/opt") || dest == "/opt" {
				errf("download %d: archives must unpack into their own directory under /opt", i)
			} else if !strings.Contains(dest, r.Version) {
				errf("download %d: unpack directory %s must include the version (side-by-side upgrades)", i, dest)
			}
			destDirs = append(destDirs, dest)
		} else if !under(dest, "/usr/local/bin") && !(under(dest, "/opt") && dest != "/opt") {
			errf("download %d: single files go to /usr/local/bin or /opt/<dir>", i)
		}
		for _, pr := range protected {
			if under(dest, pr) {
				errf("download %d: %s is a protected path", i, dest)
			}
		}
	}
	for i, l := range p.Links {
		src, ok1 := cleanAbs(l.Src)
		dest, ok2 := cleanAbs(l.Dest)
		if !ok1 || !ok2 {
			errf("link %d: src and dest must be clean absolute paths", i)
			continue
		}
		if path.Dir(dest) != "/usr/local/bin" || !binaryName.MatchString(path.Base(dest)) {
			errf("link %d: dest must be /usr/local/bin/<name>", i)
		}
		if !slices.ContainsFunc(destDirs, func(d string) bool { return under(src, d) }) {
			errf("link %d: src %s is not inside an unpacked download", i, src)
		}
	}
	// The verify command must be something this module installed; for
	// package-only modules it at least may not be a shell or interpreter.
	var installed []string
	for _, l := range p.Links {
		installed = append(installed, path.Base(l.Dest))
	}
	for _, d := range p.Downloads {
		if !d.Extract {
			installed = append(installed, path.Base(d.Dest))
		}
	}
	switch {
	case len(p.Verify.Argv) == 0 || !binaryName.MatchString(p.Verify.Argv[0]):
		errf("verify.argv[0] must be a bare command name installed by this module")
	case len(installed) > 0 && !slices.Contains(installed, p.Verify.Argv[0]):
		errf("verify.argv[0] %q is not one of the binaries this module installs %v", p.Verify.Argv[0], installed)
	case len(installed) == 0 && slices.Contains(interpreters, p.Verify.Argv[0]):
		errf("verify.argv[0] %q is a shell or interpreter", p.Verify.Argv[0])
	}
	for _, a := range p.Verify.Argv {
		if strings.ContainsAny(a, "`$;|&<>\n") || len(a) > 64 {
			errf("verify argument %q is not allowed", a)
		}
	}
	if !expectRE.MatchString(p.Verify.Expect) {
		errf("verify.expect must be a short plain string such as the version")
	} else if !strings.Contains(p.Verify.Expect, r.Version) {
		warnf("verify.expect %q does not contain the pinned version", p.Verify.Expect)
	}
	for _, n := range p.Notes {
		warnf("model note: %s", n)
	}
	return f
}
