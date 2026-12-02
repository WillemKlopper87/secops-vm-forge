// Package tailor turns the catalog into OpenSCAP tailoring files: one per
// (distro, OSCAP base), each selecting that distro's image additions and
// deselecting its image exceptions.
package tailor

import (
	"fmt"
	"strings"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/gates/oscap"
)

// Generate returns file name -> content for every tailoring file.
func Generate(cat *catalog.Catalog) (map[string][]byte, error) {
	// Timestamp derives from the catalog version so output is reproducible.
	stamp, err := time.Parse("v2006.01.2", cat.Version)
	if err != nil {
		stamp = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	out := map[string][]byte{}
	for _, d := range cat.Distros {
		for _, base := range cat.OSCAPBases() {
			body, err := oscap.Tailoring(oscap.TailoringSpec{
				ID:          fmt.Sprintf("xccdf_forge_tailoring_%s_%s", strings.ReplaceAll(d.ID, ".", ""), base),
				Benchmark:   d.SSGDatastream,
				ProfileID:   catalog.TailoredProfileID(base),
				Extends:     d.OSCAPProfiles[base],
				Title:       fmt.Sprintf("Forge %s (%s, catalog %s)", base, d.Name, cat.Version),
				Select:      cat.ImageAdditionRules(d.ID),
				Deselect:    cat.ImageExceptionRules(d.ID),
				SetValues:   fullValueIDs(cat.ImageValues(d.ID)),
				GeneratedAt: stamp,
			})
			if err != nil {
				return nil, err
			}
			out[catalog.TailoringFile(d.ID, base)] = body
		}
	}
	return out, nil
}

func fullValueIDs(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[catalog.OSCAPValuePrefix+k] = v
	}
	return out
}
