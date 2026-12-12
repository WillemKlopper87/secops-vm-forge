// Package cve is the golden-image CVE gate. The image factory copies the
// build VM's package database to the build host, Trivy turns it into a
// CycloneDX SBOM and scans that SBOM, and Evaluate decides from Trivy's JSON
// report whether the image may be registered.
//
// Policy: an image fails when it carries a vulnerability of a blocking
// severity (Critical or High by default) for which the distribution already
// ships a fix, unless the Exceptions file accepts that risk until a date that
// has not passed. Vulnerabilities with no fix yet cannot be removed by
// rebuilding, so they are counted, not blocking; running VMs pick up the fix
// through automatic security updates once it ships.
package cve

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// Vuln is one vulnerable package from a Trivy report.
type Vuln struct {
	ID        string `json:"id"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	Severity  string `json:"severity"`
}

// Report is the part of a Trivy JSON report the gate reads.
type Report struct {
	OS    string // e.g. "rocky 9.6"; empty when Trivy found no OS packages
	Vulns []Vuln
}

// trivyJSON is Trivy's `--format json` output (schema version 2).
type trivyJSON struct {
	SchemaVersion int `json:"SchemaVersion"`
	Metadata      struct {
		OS *struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
		} `json:"OS"`
	} `json:"Metadata"`
	Results []struct {
		Class           string `json:"Class"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// ParseTrivy reads a Trivy JSON report.
func ParseTrivy(r io.Reader) (Report, error) {
	var t trivyJSON
	if err := json.NewDecoder(r).Decode(&t); err != nil {
		return Report{}, fmt.Errorf("trivy report: %w", err)
	}
	if t.SchemaVersion != 2 {
		return Report{}, fmt.Errorf("trivy report: schema version %d, want 2", t.SchemaVersion)
	}
	var rep Report
	// Trivy reports family "none" when it found packages but no OS release
	// file, and then cannot match any package to an advisory.
	if o := t.Metadata.OS; o != nil && o.Family != "" && o.Family != "none" {
		rep.OS = strings.TrimSpace(o.Family + " " + o.Name)
	}
	for _, res := range t.Results {
		for _, v := range res.Vulnerabilities {
			rep.Vulns = append(rep.Vulns, Vuln{ID: v.VulnerabilityID, Package: v.PkgName,
				Installed: v.InstalledVersion, Fixed: v.FixedVersion, Severity: strings.ToUpper(v.Severity)})
		}
	}
	return rep, nil
}

// Exception accepts one CVE's risk in golden images until Expires.
type Exception struct {
	ID         string   `json:"id"`
	Package    string   `json:"package,omitempty"` // only this package; empty = any
	Distros    []string `json:"distros,omitempty"` // only these distros; empty = all
	Reason     string   `json:"reason"`
	ApprovedBy string   `json:"approvedBy"`
	Expires    string   `json:"expires"` // YYYY-MM-DD, last day the exception applies
}

// MaxExceptionDays caps how far ahead an exception may expire, so every
// accepted risk is looked at again.
const MaxExceptionDays = 90

var cveIDRe = regexp.MustCompile(`^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z]+-\d{4}[:-]\d+)$`)

// LoadExceptions reads and checks an exceptions file (see
// catalog/cve-exceptions.yaml). now is used to refuse expiry dates more than
// MaxExceptionDays ahead; expired entries load (and simply stop applying).
func LoadExceptions(path string, now time.Time) ([]Exception, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return nil, err
	}
	var f struct {
		Exceptions []Exception `json:"exceptions"`
	}
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var problems []string
	for i, e := range f.Exceptions {
		at := fmt.Sprintf("exceptions[%d] %s", i, e.ID)
		exp, err := time.Parse(time.DateOnly, e.Expires)
		switch {
		case !cveIDRe.MatchString(e.ID):
			problems = append(problems, at+": id must be a CVE, GHSA or distro advisory ID")
		case len(strings.TrimSpace(e.Reason)) < 20:
			problems = append(problems, at+": reason must be at least 20 characters")
		case strings.TrimSpace(e.ApprovedBy) == "":
			problems = append(problems, at+": approvedBy is required")
		case err != nil:
			problems = append(problems, at+": expires must be YYYY-MM-DD")
		case exp.After(now.AddDate(0, 0, MaxExceptionDays)):
			problems = append(problems, fmt.Sprintf("%s: expires more than %d days ahead", at, MaxExceptionDays))
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("%s:\n  %s", path, strings.Join(problems, "\n  "))
	}
	return f.Exceptions, nil
}

// Result is the gate's decision.
type Result struct {
	Pass     bool     `json:"pass"`
	Reason   string   `json:"reason,omitempty"`
	OS       string   `json:"os"`
	FailOn   []string `json:"failOn"`
	Total    int      `json:"total"`    // every finding, any severity
	Blocking []Vuln   `json:"blocking"` // fixable, blocking severity, not excepted
	Excepted []Vuln   `json:"excepted"` // fixable, blocking severity, accepted until a date
	Unfixed  int      `json:"unfixed"`  // blocking severity with no fix shipped yet
	Expired  []string `json:"expired,omitempty"`
}

// DefaultFailOn are the severities that block an image when a fix exists.
var DefaultFailOn = []string{"CRITICAL", "HIGH"}

// Evaluate applies the policy to a report for one distro on day now.
func Evaluate(rep Report, distro string, failOn []string, exc []Exception, now time.Time) Result {
	if len(failOn) == 0 {
		failOn = DefaultFailOn
	}
	res := Result{OS: rep.OS, FailOn: failOn, Total: len(rep.Vulns), Blocking: []Vuln{}, Excepted: []Vuln{}}
	if rep.OS == "" {
		res.Reason = "the scan found no OS packages: the package inventory is missing or unreadable"
		return res
	}
	today := now.UTC().Format(time.DateOnly)
	seen := map[Vuln]bool{}
	for _, v := range rep.Vulns {
		if !slices.Contains(failOn, v.Severity) || seen[v] {
			continue
		}
		seen[v] = true
		if v.Fixed == "" {
			res.Unfixed++
			continue
		}
		i := slices.IndexFunc(exc, func(e Exception) bool {
			return e.ID == v.ID && (e.Package == "" || e.Package == v.Package) &&
				(len(e.Distros) == 0 || slices.Contains(e.Distros, distro))
		})
		switch {
		case i < 0:
			res.Blocking = append(res.Blocking, v)
		case exc[i].Expires < today:
			res.Blocking = append(res.Blocking, v)
			if !slices.Contains(res.Expired, v.ID) {
				res.Expired = append(res.Expired, v.ID)
			}
		default:
			res.Excepted = append(res.Excepted, v)
		}
	}
	sortVulns := func(vs []Vuln) {
		slices.SortFunc(vs, func(a, b Vuln) int {
			return strings.Compare(a.Severity+a.ID+a.Package, b.Severity+b.ID+b.Package)
		})
	}
	sortVulns(res.Blocking)
	sortVulns(res.Excepted)
	res.Pass = len(res.Blocking) == 0
	if !res.Pass {
		res.Reason = fmt.Sprintf("%d fixable %s finding(s) without a current exception: rebuild with updated packages or add an exception",
			len(res.Blocking), strings.Join(failOn, "/"))
	}
	return res
}

// ErrNoPackages: an SBOM that is not a usable OS package inventory.
var ErrNoPackages = errors.New("SBOM is not a full OS package inventory")

// MinSBOMComponents guards against an SBOM made from an empty or partial
// package database (a minimal cloud image still has a few hundred).
const MinSBOMComponents = 100

// CheckSBOM confirms the file is a CycloneDX JSON SBOM that names the
// operating system and lists at least MinSBOMComponents OS packages with a
// deb or rpm package URL (without one a scanner cannot match advisories),
// and returns the number of such packages.
func CheckSBOM(r io.Reader) (int, error) {
	var b struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Type string `json:"type"`
			PURL string `json:"purl"`
		} `json:"components"`
	}
	if err := json.NewDecoder(r).Decode(&b); err != nil {
		return 0, fmt.Errorf("SBOM: %w", err)
	}
	if b.BOMFormat != "CycloneDX" {
		return 0, fmt.Errorf("SBOM: bomFormat %q, want CycloneDX", b.BOMFormat)
	}
	osFound, pkgs := false, 0
	for _, c := range b.Components {
		switch {
		case c.Type == "operating-system":
			osFound = true
		case strings.HasPrefix(c.PURL, "pkg:deb/"), strings.HasPrefix(c.PURL, "pkg:rpm/"):
			pkgs++
		}
	}
	switch {
	case !osFound:
		return pkgs, fmt.Errorf("%w: no operating-system component (OS release file missing?)", ErrNoPackages)
	case pkgs < MinSBOMComponents:
		return pkgs, fmt.Errorf("%w: %d deb/rpm packages, want at least %d", ErrNoPackages, pkgs, MinSBOMComponents)
	}
	return pkgs, nil
}
