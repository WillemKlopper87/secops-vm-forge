package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckCVEs(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	comps := []string{`{"type":"operating-system","name":"ubuntu","version":"24.04"}`}
	for i := range 150 {
		comps = append(comps, fmt.Sprintf(`{"type":"library","name":"p%d","purl":"pkg:deb/ubuntu/p%d@1.0?distro=ubuntu-24.04"}`, i, i))
	}
	sbomBody := `{"bomFormat":"CycloneDX","components":[` + strings.Join(comps, ",") + `]}`
	sbom := write("sbom.cdx.json", sbomBody)
	vulns := write("vulns.json", `{"SchemaVersion":2,"Metadata":{"OS":{"Family":"ubuntu","Name":"24.04"}},
	  "Results":[{"Class":"os-pkgs","Vulnerabilities":[
	    {"VulnerabilityID":"CVE-2026-1","PkgName":"libssl3t64","InstalledVersion":"3.0.13-0ubuntu3.4","FixedVersion":"3.0.13-0ubuntu3.5","Severity":"HIGH"},
	    {"VulnerabilityID":"CVE-2026-2","PkgName":"linux-libc-dev","InstalledVersion":"6.8.0-50","Severity":"CRITICAL"}]}]}`)
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	ev, err := checkCVEs("ubuntu-24.04", vulns, sbom, "", "critical, high", now)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(sbomBody))
	if ev.SBOMSHA256 != hex.EncodeToString(sum[:]) || ev.SBOMComponents != 150 {
		t.Errorf("SBOM evidence = %s %d", ev.SBOMSHA256, ev.SBOMComponents)
	}
	if ev.Result.Pass || len(ev.Result.Blocking) != 1 || ev.Result.Unfixed != 1 {
		t.Fatalf("no exceptions: %+v", ev.Result)
	}

	exc := write("exc.yaml", `exceptions:
  - id: CVE-2026-1
    package: libssl3t64
    reason: fixed build fails the pilot's TLS interop test
    approvedBy: secops@corp.io
    expires: 2026-12-31
`)
	if ev, err := checkCVEs("ubuntu-24.04", vulns, sbom, exc, "CRITICAL,HIGH", now); err != nil || !ev.Result.Pass || len(ev.Result.Excepted) != 1 {
		t.Fatalf("excepted: %+v %v", ev.Result, err)
	}
	if ev, err := checkCVEs("ubuntu-24.04", vulns, sbom, exc, "CRITICAL,HIGH", now.AddDate(0, 1, 0)); err != nil || ev.Result.Pass {
		t.Fatalf("exception expired by registration time must fail: %+v %v", ev.Result, err)
	}
	tiny := write("tiny.json", `{"bomFormat":"CycloneDX","components":[]}`)
	if _, err := checkCVEs("ubuntu-24.04", vulns, tiny, "", "HIGH", now); err == nil {
		t.Fatal("empty SBOM accepted")
	}
}
