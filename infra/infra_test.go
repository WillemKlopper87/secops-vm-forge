// Package infra_test checks that the declarative image-factory files agree
// with the Go control plane, so drift fails `go test` instead of a build.
package infra_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/rsyslogmeta"
	"github.com/WillemKlopper87/secops-vm-forge/internal/tailor"
)

func loadCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Load("../catalog/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAllYAMLParses(t *testing.T) {
	var n int
	for _, root := range []string{"ansible", "../.github"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			var v any
			if err := yaml.Unmarshal(b, &v); err != nil {
				t.Errorf("%s: %v", p, err)
			}
			n++
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 15 {
		t.Fatalf("only %d YAML files found; wrong working directory?", n)
	}
}

func TestGroupVarsMatchCatalog(t *testing.T) {
	cat := loadCatalog(t)
	b, err := os.ReadFile("ansible/group_vars/all.yml")
	if err != nil {
		t.Fatal(err)
	}
	var gv struct {
		Distros map[string]struct {
			Family        string `json:"family"`
			SSGDatastream string `json:"ssg_datastream"`
			SSGDSName     string `json:"ssg_ds_name"`
		} `json:"forge_distros"`
		Tailoring string `json:"forge_oscap_tailoring"`
	}
	if err := yaml.Unmarshal(b, &gv); err != nil {
		t.Fatal(err)
	}
	if len(gv.Distros) != len(cat.Distros) {
		t.Errorf("group_vars has %d distros, catalog has %d", len(gv.Distros), len(cat.Distros))
	}
	for _, d := range cat.Distros {
		g, ok := gv.Distros[d.ID]
		switch {
		case !ok:
			t.Errorf("distro %s missing from group_vars forge_distros", d.ID)
		case g.SSGDatastream != d.SSGDatastream:
			t.Errorf("%s datastream: group_vars %q != catalog %q", d.ID, g.SSGDatastream, d.SSGDatastream)
		case g.Family != d.Family:
			t.Errorf("%s family: group_vars %q != catalog %q", d.ID, g.Family, d.Family)
		case filepath.Base(g.SSGDatastream) != g.SSGDSName:
			t.Errorf("%s: ssg_ds_name %q doesn't match datastream path", d.ID, g.SSGDSName)
		}
	}
	if dir := filepath.ToSlash(filepath.Dir(catalog.TailoringPath("x", "y"))); !strings.HasPrefix(gv.Tailoring, dir+"/") {
		t.Errorf("forge_oscap_tailoring %q is not under %s", gv.Tailoring, dir)
	}
}

func TestTailoringFilesAreCurrent(t *testing.T) {
	want, err := tailor.Generate(loadCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir("oscap")
	if err != nil {
		t.Fatal(err)
	}
	var have []string
	for _, e := range entries {
		have = append(have, e.Name())
		got, err := os.ReadFile(filepath.Join("oscap", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		w, ok := want[e.Name()]
		if !ok {
			t.Errorf("oscap/%s is not generated from the catalog; delete it", e.Name())
		} else if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), w) {
			t.Errorf("oscap/%s is stale: run make tailor", e.Name())
		}
	}
	for name := range want {
		if !slices.Contains(have, name) {
			t.Errorf("oscap/%s missing: run make tailor", name)
		}
	}
}

func TestRsyslogPlaceholderMatchesAgent(t *testing.T) {
	b, err := os.ReadFile("ansible/roles/forge_siem_forwarder/files/rsyslog-meta.conf")
	if err != nil {
		t.Fatal(err)
	}
	var body []string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(l, "#") {
			body = append(body, l)
		}
	}
	if got, want := strings.Join(body, "\n"), string(rsyslogmeta.Placeholder()); got != want {
		t.Errorf("image placeholder differs from forge-agent output:\n--- file\n%s\n--- agent\n%s", got, want)
	}
}

func TestPlaybookReferencesExist(t *testing.T) {
	// Roles named in playbooks have tasks/main.yml.
	plays, _ := filepath.Glob("ansible/*.yml")
	roleRef := regexp.MustCompile(`(?m)^\s+- (forge_[a-z_]+)\s*$|name: (forge_[a-z_]+)\s*$`)
	tasksFrom := regexp.MustCompile(`(?s)name: (forge_[a-z_]+)\s+tasks_from: ([a-z_]+)`)
	for _, p := range plays {
		b, _ := os.ReadFile(p)
		for _, m := range roleRef.FindAllStringSubmatch(string(b), -1) {
			role := m[1] + m[2]
			if _, err := os.Stat(filepath.Join("ansible/roles", role, "tasks/main.yml")); err != nil {
				t.Errorf("%s references role %s without tasks/main.yml", p, role)
			}
		}
		for _, m := range tasksFrom.FindAllStringSubmatch(string(b), -1) {
			if _, err := os.Stat(filepath.Join("ansible/roles", m[1], "tasks", m[2]+".yml")); err != nil {
				t.Errorf("%s: %s tasks_from %s missing", p, m[1], m[2])
			}
		}
	}

	// Playbooks named in the Packer template exist.
	hcl, err := os.ReadFile("packer/forge.pkr.hcl")
	if err != nil {
		t.Fatal(err)
	}
	pf := regexp.MustCompile(`playbook_file\s*=\s*"\$\{local\.ansible\}/([^"]+)"`)
	ms := pf.FindAllStringSubmatch(string(hcl), -1)
	if len(ms) != 6 {
		t.Errorf("expected 6 ansible provisioners in packer template, found %d", len(ms))
	}
	for _, m := range ms {
		if _, err := os.Stat(filepath.Join("ansible", m[1])); err != nil {
			t.Errorf("packer references missing playbook %s", m[1])
		}
	}

	// Every catalog target × distro has a Packer source "<provider>-<distro>"
	// mapped to the right distro/provider, and the CI build list matches.
	cat := loadCatalog(t)
	src := regexp.MustCompile(`(?m)^\s+name\s+=\s+"([a-z0-9.-]+)"\s*$`)
	var names []string
	for _, m := range src.FindAllStringSubmatch(string(hcl), -1) {
		names = append(names, m[1])
	}
	wf, err := os.ReadFile("../.github/workflows/image-factory.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Env struct {
			Builds string `json:"BUILDS"`
		} `json:"env"`
	}
	if err := yaml.Unmarshal(wf, &doc); err != nil {
		t.Fatal(err)
	}
	var ci []struct{ Source, Distro, Target, Provider, Builder string }
	if err := json.Unmarshal([]byte(doc.Env.Builds), &ci); err != nil {
		t.Fatalf("workflow BUILDS is not valid JSON: %v", err)
	}
	for _, tg := range cat.Targets {
		for _, d := range cat.Distros {
			name := tg.Provider + "-" + d.ID
			if !slices.Contains(names, name) {
				t.Errorf("no packer source named %s", name)
			}
			if !strings.Contains(string(hcl), fmt.Sprintf(`"%s" = { distro = "%s", provider = "%s" }`, name, d.ID, tg.Provider)) &&
				!regexp.MustCompile(`"`+regexp.QuoteMeta(name)+`"\s+= \{ distro = "`+regexp.QuoteMeta(d.ID)+`", provider = "`+tg.Provider+`" \}`).Match(hcl) {
				t.Errorf("packer locals.builds has no correct entry for %s", name)
			}
			found := false
			for _, b := range ci {
				if b.Source == name {
					found = true
					if b.Distro != d.ID || b.Target != tg.ID || b.Provider != tg.Provider {
						t.Errorf("CI build %s maps to %s/%s/%s, want %s/%s/%s", name, b.Distro, b.Target, b.Provider, d.ID, tg.ID, tg.Provider)
					}
				}
			}
			if !found {
				t.Errorf("CI BUILDS has no entry for %s", name)
			}
		}
	}
	if len(ci) != len(cat.Targets)*len(cat.Distros) {
		t.Errorf("CI BUILDS has %d entries, catalog implies %d", len(ci), len(cat.Targets)*len(cat.Distros))
	}
}
