package infra_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const provisionDir = "ansible/provision"

// The VM runs the bundle with plain ansible-core: no extra collections.
func TestProvisionUsesBuiltinModulesOnly(t *testing.T) {
	fqcn := regexp.MustCompile(`(?m)^\s*-?\s*([a-z0-9_]+\.[a-z0-9_]+\.[a-z0-9_]+):`)
	var n int
	filepath.WalkDir(provisionDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yml") {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, m := range fqcn.FindAllStringSubmatch(string(b), -1) {
			n++
			if !strings.HasPrefix(m[1], "ansible.builtin.") {
				t.Errorf("%s uses %s; the provisioning bundle may only use ansible.builtin modules", p, m[1])
			}
		}
		return nil
	})
	if n < 50 {
		t.Fatalf("only %d module calls found; regex or path wrong?", n)
	}
}

func TestEveryCatalogEntryHasARole(t *testing.T) {
	cat := loadCatalog(t)
	has := func(role string) bool {
		_, err := os.Stat(filepath.Join(provisionDir, "roles", role, "tasks", "main.yml"))
		return err == nil
	}
	for _, m := range cat.Modules {
		if !has(m.AnsibleRole) {
			t.Errorf("catalog module %s: no role %s in the bundle", m.ID, m.AnsibleRole)
		}
	}
	for _, r := range cat.Roles {
		if !has(r.Overlay) {
			t.Errorf("catalog role %s: no overlay %s in the bundle", r.ID, r.Overlay)
		}
	}
}

func TestBundlePinsMatchCatalog(t *testing.T) {
	cat := loadCatalog(t)
	b, err := os.ReadFile(filepath.Join(provisionDir, "group_vars", "all.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var gv struct {
		Pins map[string]map[string]any `json:"forge_catalog_pins"`
	}
	if err := yaml.Unmarshal(b, &gv); err != nil {
		t.Fatal(err)
	}
	for _, m := range cat.Modules {
		p, ok := gv.Pins[m.ID]
		switch {
		case !ok:
			t.Errorf("no bundle pin for catalog module %s", m.ID)
		case p["version"] != m.Version:
			t.Errorf("%s: bundle pins %v, catalog says %s", m.ID, p["version"], m.Version)
		}
	}
	if len(gv.Pins) != len(cat.Modules) {
		t.Errorf("bundle has %d pins, catalog has %d modules", len(gv.Pins), len(cat.Modules))
	}
}
