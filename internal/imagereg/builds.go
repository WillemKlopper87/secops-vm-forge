package imagereg

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
)

// Build is one Packer source in infra/packer/builds.json, the single list
// used by the build scripts, the optional GitHub workflow and the tests.
type Build struct {
	Source   string `json:"source"`   // Packer source name, <provider>-<distro>
	Distro   string `json:"distro"`   // catalog distro ID
	Target   string `json:"target"`   // catalog target ID
	Builder  string `json:"builder"`  // Packer builder type
	Provider string `json:"provider"` // aws | azure | vsphere
	Runner   string `json:"runner"`   // CI runner label (GitHub workflow only)
}

// LoadBuilds reads builds.json and checks every entry against the catalog.
func LoadBuilds(path string, cat *catalog.Catalog) ([]Build, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var builds []Build
	if err := dec.Decode(&builds); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	seen := map[string]bool{}
	for _, x := range builds {
		t := cat.Target(x.Target)
		switch {
		case seen[x.Source]:
			return nil, fmt.Errorf("builds: duplicate source %s", x.Source)
		case cat.Distro(x.Distro) == nil:
			return nil, fmt.Errorf("builds: %s: unknown distro %s", x.Source, x.Distro)
		case t == nil:
			return nil, fmt.Errorf("builds: %s: unknown target %s", x.Source, x.Target)
		case t.Provider != x.Provider:
			return nil, fmt.Errorf("builds: %s: target %s is %s, not %s", x.Source, x.Target, t.Provider, x.Provider)
		case x.Source != x.Provider+"-"+x.Distro:
			return nil, fmt.Errorf("builds: source %s must be named %s-%s", x.Source, x.Provider, x.Distro)
		}
		seen[x.Source] = true
	}
	return builds, nil
}

// SelectBuilds filters by provider or source name ("" = all).
func SelectBuilds(builds []Build, only string) ([]Build, error) {
	var out []Build
	for _, b := range builds {
		if only == "" || b.Provider == only || b.Source == only {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no build matches %q", only)
	}
	return out, nil
}
