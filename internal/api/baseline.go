package api

import (
	"net/http"

	catalogdata "github.com/WillemKlopper87/secops-vm-forge/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/baseline"
	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
)

type baselineView struct {
	Catalog  *catalog.Catalog
	Distro   *catalog.Distro
	Role     *catalog.Role
	Profile  string // upstream SSG profile the tailoring extends
	Values   map[string]string
	Sections []baseline.SectionView
	Summary  baseline.Summary
}

// pageBaseline explains the hardening baseline for one distro and role, as
// a checklist people can learn from. Anyone signed in may read it.
func (s *Server) pageBaseline(w http.ResponseWriter, r *http.Request, id Identity) {
	b, err := baseline.Parse(catalogdata.Baseline, s.Catalog)
	if err != nil {
		// A catalog loaded from disk can be newer than the embedded
		// explanations (a new register entry); say so rather than show a
		// checklist that is silently incomplete.
		s.Log.Error("baseline", "err", err)
		s.render(w, r, id, http.StatusInternalServerError, "error", "Baseline",
			"The baseline explanations are out of date with the catalog. Update catalog/baseline.yaml.")
		return
	}
	d := s.Catalog.Distro(r.URL.Query().Get("distro"))
	if d == nil {
		d = &s.Catalog.Distros[0]
	}
	role := s.Catalog.Role(r.URL.Query().Get("role"))
	if role == nil {
		role = s.Catalog.Role("server")
	}
	if role == nil {
		role = &s.Catalog.Roles[0]
	}
	secs, sum := b.For(s.Catalog, d, role)
	s.render(w, r, id, http.StatusOK, "baseline", "Baseline: "+d.Name, baselineView{
		Catalog: s.Catalog, Distro: d, Role: role, Profile: d.OSCAPProfiles[role.OSCAPBase],
		Values: s.Catalog.ImageValues(d.ID), Sections: secs, Summary: sum,
	})
}
