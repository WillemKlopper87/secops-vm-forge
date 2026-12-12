// Command forge-imagereg is the image factory's glue between Packer, OpenSCAP
// and the image registry. It runs in CI, never on hosts.
//
//	forge-imagereg builds   -catalog catalog.yaml -builds infra/packer/builds.json [-only aws|<source>] [-json]
//	forge-imagereg tailor   -catalog catalog.yaml -out infra/oscap [-datastream ubuntu-24.04=/path/ds.xml ...]
//	forge-imagereg gate     -catalog catalog.yaml -distro rocky-9 -arf build/rocky-9/arf.xml [-json out.json]
//	forge-imagereg cvegate  -distro rocky-9 -vulns build/rocky-9/vulns.json -sbom build/rocky-9/sbom.cdx.json \
//	                        [-exceptions catalog/cve-exceptions.yaml] [-fail-on CRITICAL,HIGH] [-json out.json]
//	forge-imagereg register -catalog catalog.yaml -distro rocky-9 -target aws-eu-west-1 -region eu-west-1 \
//	                        -manifest packer-manifest.json -build rocky-9 -arf build/rocky-9/arf.xml \
//	                        -vulns build/rocky-9/vulns.json -sbom build/rocky-9/sbom.cdx.json \
//	                        -images catalog/images.yaml -version 2026.12.1 -ssg-version 0.1.79
//	(register writes to Postgres instead of -images when FORGE_DATABASE_URL is set)
//	forge-imagereg import   -catalog catalog.yaml -images catalog/images.yaml   (into FORGE_DATABASE_URL)
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/cve"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/oscap"
	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/tailor"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: forge-imagereg builds|tailor|gate|cvegate|register|import [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "builds":
		err = cmdBuilds(os.Args[2:])
	case "tailor":
		err = cmdTailor(os.Args[2:])
	case "gate":
		err = cmdGate(os.Args[2:])
	case "cvegate":
		err = cmdCVEGate(os.Args[2:])
	case "register":
		err = cmdRegister(os.Args[2:])
	case "import":
		err = cmdImport(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "forge-imagereg:", err)
		os.Exit(1)
	}
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// ---- builds ------------------------------------------------------------------

// cmdBuilds prints the validated build list, so shell scripts need no jq:
// one tab-separated "source distro target builder provider" line per build.
func cmdBuilds(args []string) error {
	fs := flag.NewFlagSet("builds", flag.ExitOnError)
	catPath := fs.String("catalog", "catalog/catalog.yaml", "catalog file")
	path := fs.String("builds", "infra/packer/builds.json", "build list")
	only := fs.String("only", "", "provider (aws|azure|vsphere) or source name; empty = all")
	asJSON := fs.Bool("json", false, "print a JSON array instead of TSV")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	cat, err := catalog.Load(*catPath)
	if err != nil {
		return err
	}
	all, err := imagereg.LoadBuilds(*path, cat)
	if err != nil {
		return err
	}
	sel, err := imagereg.SelectBuilds(all, *only)
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.Marshal(sel)
		fmt.Println(string(b))
		return nil
	}
	for _, b := range sel {
		fmt.Printf("%s\t%s\t%s\t%s\t%s\n", b.Source, b.Distro, b.Target, b.Builder, b.Provider)
	}
	return nil
}

// ---- tailor ------------------------------------------------------------------

func cmdTailor(args []string) error {
	fs := flag.NewFlagSet("tailor", flag.ExitOnError)
	catPath := fs.String("catalog", "catalog/catalog.yaml", "catalog file")
	out := fs.String("out", "infra/oscap", "output directory")
	var ds multiFlag
	fs.Var(&ds, "datastream", "distro=path to a datastream; verifies every referenced rule/profile ID exists (repeatable)")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	cat, err := catalog.Load(*catPath)
	if err != nil {
		return err
	}
	dsByDistro := map[string]string{}
	for _, d := range ds {
		k, v, ok := strings.Cut(d, "=")
		if !ok || cat.Distro(k) == nil {
			return fmt.Errorf("-datastream %q: want <known-distro>=<path>", d)
		}
		dsByDistro[k] = v
	}
	if err := os.MkdirAll(*out, 0o755); err != nil { // #nosec G301 -- non-secret output directory, world-readable by design
		return err
	}
	files, err := tailor.Generate(cat)
	if err != nil {
		return err
	}
	var problems []string
	for _, d := range cat.Distros {
		if path, ok := dsByDistro[d.ID]; ok {
			problems = append(problems, verifyIDs(cat, d, path, cat.ImageExceptionRules(d.ID))...)
		}
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		p := filepath.Join(*out, n)
		if err := os.WriteFile(p, files[n], 0o644); err != nil { // #nosec G306 -- non-secret output file, world-readable by design
			return err
		}
		fmt.Println("wrote", p)
	}
	if len(problems) > 0 {
		return fmt.Errorf("catalog does not match the datastream:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}

func verifyIDs(cat *catalog.Catalog, d catalog.Distro, dsPath string, imageRules []string) []string {
	f, err := os.Open(dsPath) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return []string{err.Error()}
	}
	defer f.Close()
	idx, err := oscap.IndexDatastream(f)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", dsPath, err)}
	}
	var problems []string
	for base, p := range d.OSCAPProfiles {
		if !idx.Profiles[p] {
			problems = append(problems, fmt.Sprintf("%s: profile %s (%s) not found", d.ID, p, base))
		}
	}
	check := func(src, id string) {
		if !idx.Rules[id] {
			problems = append(problems, fmt.Sprintf("%s: rule %s (from %s) not found", d.ID, id, src))
		}
	}
	for _, id := range imageRules {
		check("imageExceptions", id)
	}
	for _, id := range cat.ImageAdditionRules(d.ID) {
		check("imageAdditions", id)
		// An addition the base profile already selects changes nothing and
		// mislabels a Level 1 rule as a curated Level 2 one.
		for base, p := range d.OSCAPProfiles {
			if idx.Selected[p][id] {
				problems = append(problems, fmt.Sprintf("%s: rule %s (from imageAdditions) is already selected by the %s profile %s; leave %s out of that entry's distros",
					d.ID, id, base, p, d.ID))
			}
		}
	}
	for k := range cat.ImageValues(d.ID) {
		if id := catalog.OSCAPValuePrefix + k; !idx.Values[id] {
			problems = append(problems, fmt.Sprintf("%s: variable %s (oscapValues/imageAdditions) not found", d.ID, id))
		}
	}
	for _, r := range cat.Roles {
		for _, e := range r.StandingExceptions {
			for _, id := range e.RuleIDs {
				check("role "+r.ID+" "+e.ID, id)
			}
		}
	}
	slices.Sort(problems)
	return slices.Compact(problems)
}

// ---- gate --------------------------------------------------------------------

func scoreARF(cat *catalog.Catalog, distroID, arfPath string) (oscap.Score, error) {
	d := cat.Distro(distroID)
	if d == nil {
		return oscap.Score{}, fmt.Errorf("unknown distro %q", distroID)
	}
	f, err := os.Open(arfPath) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return oscap.Score{}, err
	}
	defer f.Close()
	// Image exceptions are deselected in the tailored profile, so at image
	// time nothing is allowed to fail.
	s, err := oscap.Evaluate(f, nil)
	if err != nil {
		return s, err
	}
	s.RequireEvaluated(d.MinEvaluatedRules)
	return s, nil
}

func cmdGate(args []string) error {
	fs := flag.NewFlagSet("gate", flag.ExitOnError)
	catPath := fs.String("catalog", "catalog/catalog.yaml", "catalog file")
	distro := fs.String("distro", "", "distro ID")
	arf := fs.String("arf", "", "ARF results from the image build")
	jsonOut := fs.String("json", "", "write the score as JSON here")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	cat, err := catalog.Load(*catPath)
	if err != nil {
		return err
	}
	s, err := scoreARF(cat, *distro, *arf)
	if err != nil {
		return err
	}
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(s, "", "  ")
		if err := os.WriteFile(*jsonOut, b, 0o644); err != nil { // #nosec G306 -- non-secret output file, world-readable by design
			return err
		}
	}
	fmt.Printf("%s: %.1f%% (%d passed, %d failed, %d evaluated, %d notapplicable)\n",
		*distro, s.Percent, s.Passed, len(s.Failed), s.Evaluated, s.NotApplicable)
	for _, id := range s.Failed {
		fmt.Println("  FAIL", id)
	}
	if !s.Pass {
		return errors.New("image gate failed: " + s.Reason)
	}
	fmt.Println("image gate passed")
	return nil
}

// ---- cvegate ------------------------------------------------------------------

// cveEvidence is what the CVE gate checked: the SBOM's digest and size and
// the gate result.
type cveEvidence struct {
	SBOMSHA256     string
	SBOMComponents int
	Result         cve.Result
}

// checkCVEs checks the SBOM and applies the CVE policy to the Trivy report.
func checkCVEs(distro, vulnsPath, sbomPath, excPath, failOn string, now time.Time) (cveEvidence, error) {
	var ev cveEvidence
	sb, err := os.ReadFile(sbomPath) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return ev, err
	}
	if ev.SBOMComponents, err = cve.CheckSBOM(bytes.NewReader(sb)); err != nil {
		return ev, fmt.Errorf("%s: %w", sbomPath, err)
	}
	sum := sha256.Sum256(sb)
	ev.SBOMSHA256 = hex.EncodeToString(sum[:])
	f, err := os.Open(vulnsPath) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return ev, err
	}
	defer f.Close()
	rep, err := cve.ParseTrivy(f)
	if err != nil {
		return ev, fmt.Errorf("%s: %w", vulnsPath, err)
	}
	var exc []cve.Exception
	if excPath != "" {
		if exc, err = cve.LoadExceptions(excPath, now); err != nil {
			return ev, err
		}
	}
	var sev []string
	for _, s := range strings.Split(failOn, ",") {
		if s = strings.ToUpper(strings.TrimSpace(s)); s != "" {
			sev = append(sev, s)
		}
	}
	ev.Result = cve.Evaluate(rep, distro, sev, exc, now)
	return ev, nil
}

func printCVEs(distro string, ev cveEvidence) {
	r := ev.Result
	fmt.Printf("%s: %s, %d SBOM components, %d findings; blocking %d, excepted %d, %s with no fix yet %d\n",
		distro, r.OS, ev.SBOMComponents, r.Total, len(r.Blocking), len(r.Excepted), strings.Join(r.FailOn, "/"), r.Unfixed)
	for _, v := range r.Blocking {
		fmt.Printf("  BLOCK  %-8s %s %s %s -> %s\n", v.Severity, v.ID, v.Package, v.Installed, v.Fixed)
	}
	for _, v := range r.Excepted {
		fmt.Printf("  EXCEPT %-8s %s %s\n", v.Severity, v.ID, v.Package)
	}
	for _, id := range r.Expired {
		fmt.Printf("  exception for %s has expired\n", id)
	}
}

func cmdCVEGate(args []string) error {
	fs := flag.NewFlagSet("cvegate", flag.ExitOnError)
	distro := fs.String("distro", "", "distro ID")
	vulns := fs.String("vulns", "", "Trivy JSON report of the image SBOM")
	sbom := fs.String("sbom", "", "CycloneDX SBOM of the image")
	exc := fs.String("exceptions", "catalog/cve-exceptions.yaml", "accepted CVE risks; empty = none")
	failOn := fs.String("fail-on", strings.Join(cve.DefaultFailOn, ","), "severities that block when a fix exists")
	jsonOut := fs.String("json", "", "write the result as JSON here")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError
	if *distro == "" || *vulns == "" || *sbom == "" {
		return errors.New("cvegate: -distro, -vulns and -sbom are required")
	}
	ev, err := checkCVEs(*distro, *vulns, *sbom, *exc, *failOn, time.Now())
	if err != nil {
		return err
	}
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(map[string]any{"sbomSha256": ev.SBOMSHA256, "sbomComponents": ev.SBOMComponents, "result": ev.Result}, "", "  ")
		if err := os.WriteFile(*jsonOut, b, 0o644); err != nil { // #nosec G306 -- non-secret output file, world-readable by design
			return err
		}
	}
	printCVEs(*distro, ev)
	if !ev.Result.Pass {
		return errors.New("CVE gate failed: " + ev.Result.Reason)
	}
	fmt.Println("CVE gate passed")
	return nil
}

// ---- register ----------------------------------------------------------------

func cmdRegister(args []string) error {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	catPath := fs.String("catalog", "catalog/catalog.yaml", "catalog file")
	distro := fs.String("distro", "", "distro ID")
	target := fs.String("target", "", "catalog target ID")
	region := fs.String("region", "", "AWS region of the AMI")
	manifest := fs.String("manifest", "packer-manifest.json", "Packer manifest file")
	build := fs.String("build", "", "Packer build (source) name; defaults to -distro")
	arf := fs.String("arf", "", "ARF results from the image build")
	images := fs.String("images", "catalog/images.yaml", "registry file")
	version := fs.String("version", "", "image version, e.g. 2026.12.1")
	ssgVersion := fs.String("ssg-version", "", "ComplianceAsCode/SSG version used")
	source := fs.String("source-image", "", "upstream source image ID")
	refFlag := fs.String("ref", "", "image reference for azure (gallery image version ID) and vsphere (folder/template)")
	vulns := fs.String("vulns", "", "Trivy JSON report of the image SBOM")
	sbom := fs.String("sbom", "", "CycloneDX SBOM of the image")
	excPath := fs.String("cve-exceptions", "catalog/cve-exceptions.yaml", "accepted CVE risks; empty = none")
	failOn := fs.String("fail-on", strings.Join(cve.DefaultFailOn, ","), "severities that block when a fix exists")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	if *distro == "" || *target == "" || *arf == "" || *version == "" || *vulns == "" || *sbom == "" {
		return errors.New("register: -distro, -target, -arf, -vulns, -sbom and -version are required")
	}
	if *build == "" {
		*build = *distro
	}
	cat, err := catalog.Load(*catPath)
	if err != nil {
		return err
	}
	t := cat.Target(*target)
	if t == nil {
		return fmt.Errorf("register: unknown target %q", *target)
	}
	// Re-score rather than trusting an earlier step: register must never
	// record an image that failed the gate.
	s, err := scoreARF(cat, *distro, *arf)
	if err != nil {
		return err
	}
	if !s.Pass {
		return errors.New("register: refusing to register an image that fails the gate: " + s.Reason)
	}
	// Same for the CVE gate. Exceptions are checked as of now, so one that
	// expired since the build blocks registration.
	ev, err := checkCVEs(*distro, *vulns, *sbom, *excPath, *failOn, time.Now())
	if err != nil {
		return err
	}
	if !ev.Result.Pass {
		printCVEs(*distro, ev)
		return errors.New("register: refusing to register an image that fails the CVE gate: " + ev.Result.Reason)
	}
	mb, err := os.ReadFile(*manifest)
	if err != nil {
		return err
	}
	art, err := imagereg.LastArtifact(mb, *build)
	if err != nil {
		return err
	}
	ref, err := imagereg.ResolveRef(t.Provider, art, *region, *refFlag, *version)
	if err != nil {
		return err
	}
	img := imagereg.Image{
		Distro: *distro, Target: *target, Ref: ref, Version: *version,
		BuiltAt: time.Now().UTC().Truncate(time.Second), OSCAPScore: float64(int(s.Percent*10)) / 10,
		OSCAPEvaluated: s.Evaluated, SSGVersion: *ssgVersion, BuildRunID: art.RunUUID, SourceImage: *source,
		SBOMSHA256: ev.SBOMSHA256, CVEUnfixed: ev.Result.Unfixed, CVEExcepted: len(ev.Result.Excepted),
	}
	if url := os.Getenv("FORGE_DATABASE_URL"); url != "" {
		pg, err := store.OpenPostgres(context.Background(), url)
		if err != nil {
			return err
		}
		defer pg.Close()
		if err := pg.Migrate(context.Background()); err != nil {
			return err
		}
		if err := pg.RegisterImage(context.Background(), img); err != nil {
			return err
		}
	} else if err := imagereg.AppendStatic(*images, img); err != nil {
		return err
	}
	fmt.Printf("registered %s %s -> %s (%.1f%%, SBOM sha256:%s, %d CVE exception(s), %d with no fix yet)\n",
		*distro, *target, ref, img.OSCAPScore, ev.SBOMSHA256[:12], img.CVEExcepted, img.CVEUnfixed)
	return nil
}

// ---- import ------------------------------------------------------------------

// cmdImport loads a reviewed registry file (what register writes when there
// is no database) into Postgres. Entries already present (same ref) are
// skipped, so it can be re-run. It does not re-score: use it only for files
// that register produced or that were reviewed, never for placeholders in a
// production database.
func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	catPath := fs.String("catalog", "catalog/catalog.yaml", "catalog file")
	images := fs.String("images", "catalog/images.yaml", "registry file to import")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	url := os.Getenv("FORGE_DATABASE_URL")
	if url == "" {
		return errors.New("import: set FORGE_DATABASE_URL")
	}
	cat, err := catalog.Load(*catPath)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*images)
	if err != nil {
		return err
	}
	reg, err := imagereg.ParseStatic(b)
	if err != nil {
		return err
	}
	all := reg.Images()
	for _, img := range all {
		if cat.Distro(img.Distro) == nil || cat.Target(img.Target) == nil || img.Ref == "" || img.Version == "" {
			return fmt.Errorf("import: %q is not a valid entry for this catalog (distro %q, target %q)", img.Ref, img.Distro, img.Target)
		}
	}
	ctx := context.Background()
	pg, err := store.OpenPostgres(ctx, url)
	if err != nil {
		return err
	}
	defer pg.Close()
	if err := pg.Migrate(ctx); err != nil {
		return err
	}
	added := 0
	for _, img := range all {
		ok, err := pg.ImportImage(ctx, img)
		if err != nil {
			return err
		}
		if ok {
			added++
			fmt.Printf("imported %s %s %s\n", img.Distro, img.Target, img.Ref)
		}
	}
	fmt.Printf("%d imported, %d already registered\n", added, len(all)-added)
	return nil
}
