package cve

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const report = `{
  "SchemaVersion": 2,
  "Metadata": {"OS": {"Family": "rocky", "Name": "9.6"}},
  "Results": [{
    "Target": "rootfs (rocky 9.6)", "Class": "os-pkgs",
    "Vulnerabilities": [
      {"VulnerabilityID": "CVE-2026-1000", "PkgName": "openssl-libs", "InstalledVersion": "3.2.2-6", "FixedVersion": "3.2.2-7", "Severity": "CRITICAL"},
      {"VulnerabilityID": "CVE-2026-1000", "PkgName": "openssl-libs", "InstalledVersion": "3.2.2-6", "FixedVersion": "3.2.2-7", "Severity": "CRITICAL"},
      {"VulnerabilityID": "CVE-2026-2000", "PkgName": "glibc", "InstalledVersion": "2.34-100", "FixedVersion": "2.34-101", "Severity": "HIGH"},
      {"VulnerabilityID": "CVE-2026-3000", "PkgName": "kernel", "InstalledVersion": "5.14.0-503", "Severity": "HIGH"},
      {"VulnerabilityID": "CVE-2026-4000", "PkgName": "vim-minimal", "InstalledVersion": "8.2", "FixedVersion": "8.3", "Severity": "MEDIUM"}
    ]
  }]
}`

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func parse(t *testing.T, s string) Report {
	t.Helper()
	r, err := ParseTrivy(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEvaluate(t *testing.T) {
	rep := parse(t, report)
	if rep.OS != "rocky 9.6" || len(rep.Vulns) != 5 {
		t.Fatalf("parsed %+v", rep)
	}

	res := Evaluate(rep, "rocky-9", nil, nil, now)
	if res.Pass || len(res.Blocking) != 2 || res.Unfixed != 1 || res.Total != 5 {
		t.Fatalf("no exceptions: %+v", res)
	}
	if res.Blocking[0].ID != "CVE-2026-1000" || res.Blocking[1].ID != "CVE-2026-2000" {
		t.Errorf("blocking order (critical first) = %+v", res.Blocking)
	}

	exc := []Exception{
		{ID: "CVE-2026-1000", Package: "openssl-libs", Expires: "2026-12-31"},
		{ID: "CVE-2026-2000", Distros: []string{"rocky-9"}, Expires: "2026-12-10"}, // last day: still applies
	}
	if res := Evaluate(rep, "rocky-9", nil, exc, now); !res.Pass || len(res.Excepted) != 2 {
		t.Fatalf("both excepted: %+v", res)
	}
	if res := Evaluate(rep, "ubuntu-24.04", nil, exc, now); res.Pass || len(res.Blocking) != 1 {
		t.Fatalf("exception for another distro must not apply: %+v", res)
	}
	exc[0].Package = "openssl"
	if res := Evaluate(rep, "rocky-9", nil, exc, now); res.Pass {
		t.Fatalf("exception for another package must not apply: %+v", res)
	}
	exc[0].Package = ""
	if res := Evaluate(rep, "rocky-9", nil, exc, now.AddDate(0, 0, 1)); res.Pass || len(res.Expired) != 1 || res.Expired[0] != "CVE-2026-2000" {
		t.Fatalf("expired exception: %+v", res)
	}
	if res := Evaluate(rep, "rocky-9", []string{"CRITICAL", "HIGH", "MEDIUM"}, exc, now); res.Pass || res.Blocking[0].ID != "CVE-2026-4000" {
		t.Fatalf("medium as blocking: %+v", res)
	}
}

func TestEvaluateRefusesEmptyInventory(t *testing.T) {
	for _, s := range []string{
		`{"SchemaVersion": 2, "Results": []}`,
		`{"SchemaVersion": 2, "Metadata": {"OS": {"Family": "none", "Name": ""}}, "Results": []}`,
	} {
		rep := parse(t, s)
		if res := Evaluate(rep, "rocky-9", nil, nil, now); res.Pass || !strings.Contains(res.Reason, "no OS packages") {
			t.Fatalf("scan without an OS passed: %s -> %+v", s, res)
		}
	}
	if _, err := ParseTrivy(strings.NewReader(`{"SchemaVersion": 1}`)); err == nil {
		t.Fatal("schema 1 accepted")
	}
}

func TestLoadExceptions(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "x.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := `exceptions:
  - id: CVE-2026-1000
    package: openssl-libs
    reason: fix breaks FIPS provider load; vendor erratum pending
    approvedBy: secops@corp.io
    expires: 2027-01-31
`
	if e, err := LoadExceptions(write(good), now); err != nil || len(e) != 1 {
		t.Fatalf("good file: %v %v", e, err)
	}
	if e, err := LoadExceptions(write("exceptions: []\n"), now); err != nil || len(e) != 0 {
		t.Fatalf("empty file: %v %v", e, err)
	}
	for name, bad := range map[string]string{
		"bad id":       strings.Replace(good, "CVE-2026-1000", "openssl bug", 1),
		"short reason": strings.Replace(good, "fix breaks FIPS provider load; vendor erratum pending", "later", 1),
		"no approver":  strings.Replace(good, "approvedBy: secops@corp.io", "approvedBy: \"\"", 1),
		"bad date":     strings.Replace(good, "2027-01-31", "31/01/2027", 1),
		"too far":      strings.Replace(good, "2027-01-31", fmt.Sprint(now.AddDate(0, 0, MaxExceptionDays+1).Format(time.DateOnly)), 1),
		"unknown key":  good + "    ticket: X\n",
	} {
		if _, err := LoadExceptions(write(bad), now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// sbomFixture is a CycloneDX SBOM with an OS component (when withOS) and n
// rpm packages, of which the first noPURL have no package URL.
func sbomFixture(withOS bool, n, noPURL int) string {
	var c []string
	if withOS {
		c = append(c, `{"type":"operating-system","name":"rocky","version":"9.6"}`)
	}
	for i := range n {
		if i < noPURL {
			c = append(c, `{"type":"library","name":"p"}`)
		} else {
			c = append(c, fmt.Sprintf(`{"type":"library","name":"p%d","purl":"pkg:rpm/rocky/p%d@1.0-1.el9?arch=x86_64&distro=rocky-9.6"}`, i, i))
		}
	}
	return `{"bomFormat":"CycloneDX","components":[` + strings.Join(c, ",") + `]}`
}

func TestCheckSBOM(t *testing.T) {
	if n, err := CheckSBOM(strings.NewReader(sbomFixture(true, MinSBOMComponents, 0))); err != nil || n != MinSBOMComponents {
		t.Fatalf("good SBOM: %d %v", n, err)
	}
	if _, err := CheckSBOM(strings.NewReader(sbomFixture(true, 5, 0))); !errors.Is(err, ErrNoPackages) {
		t.Fatalf("tiny SBOM: %v", err)
	}
	// What Trivy writes when it finds the package database but no OS
	// release file: packages without package URLs and no OS component.
	if _, err := CheckSBOM(strings.NewReader(sbomFixture(false, 150, 150))); !errors.Is(err, ErrNoPackages) {
		t.Fatalf("SBOM without OS: %v", err)
	}
	if _, err := CheckSBOM(strings.NewReader(sbomFixture(true, 150, 60))); !errors.Is(err, ErrNoPackages) {
		t.Fatalf("SBOM with too few package URLs: %v", err)
	}
	if _, err := CheckSBOM(strings.NewReader(`{"spdxVersion":"SPDX-2.3"}`)); err == nil {
		t.Fatal("SPDX accepted as CycloneDX")
	}
}

// The committed exceptions file must always load.
func TestCatalogExceptionsFile(t *testing.T) {
	if _, err := LoadExceptions("../../../catalog/cve-exceptions.yaml", time.Now()); err != nil {
		t.Fatal(err)
	}
}
