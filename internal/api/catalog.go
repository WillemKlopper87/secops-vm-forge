package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/scaffold"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
)

// RoleCatalog maintains the software catalog (IdP group <prefix>catalog).
const RoleCatalog = "catalog-maintainer"

type CatalogRequestInput struct {
	ToolName      string   `json:"toolName"`
	ModuleID      string   `json:"moduleId"`
	Version       string   `json:"version"`
	Homepage      string   `json:"homepage"`
	Roles         []string `json:"roles"`
	Justification string   `json:"justification"`
}

// scaffoldRequest is the spec forge-scaffold consumes; validating with the
// same rules means an accepted portal request is always valid scaffold input.
func (s *Server) scaffoldRequest(c store.CatalogRequest) scaffold.Request {
	var distros []string
	for _, d := range s.Catalog.Distros {
		distros = append(distros, d.ID)
	}
	return scaffold.Request{
		ID: c.ModuleID, Name: c.ToolName, Version: c.Version, Homepage: c.Homepage,
		AllowedRoles: c.Roles, SupportedDistros: distros, Justification: c.Justification,
		RequestedBy: c.Requester, PortalRequestID: c.ID,
	}
}

func (s *Server) SubmitCatalogRequest(ctx context.Context, id Identity, in CatalogRequestInput) (int64, error) {
	if !id.Has(RoleRequester) {
		return 0, problem(http.StatusForbidden, "requester role required")
	}
	c := store.CatalogRequest{
		Requester: id.Email, Team: id.Team, ToolName: strings.TrimSpace(in.ToolName), ModuleID: strings.TrimSpace(in.ModuleID),
		Version: strings.TrimSpace(in.Version), Homepage: strings.TrimSpace(in.Homepage), Roles: in.Roles,
		Justification: strings.TrimSpace(in.Justification),
	}
	if err := s.scaffoldRequest(c).Validate(); err != nil {
		return 0, problem(http.StatusUnprocessableEntity, "%s", strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	for _, r := range c.Roles {
		if s.Catalog.Role(r) == nil {
			return 0, problem(http.StatusUnprocessableEntity, "unknown role %q", r)
		}
	}
	if s.Catalog.Module(c.ModuleID) != nil {
		return 0, problem(http.StatusConflict, "%s is already in the catalog", c.ModuleID)
	}
	n, err := s.Store.CreateCatalogRequest(ctx, c)
	if err != nil {
		return 0, err
	}
	s.audit(ctx, id, "catalog-request", "", map[string]any{"catalogRequest": n, "module": c.ModuleID, "version": c.Version})
	return n, nil
}

func (s *Server) ListCatalogRequests(ctx context.Context, id Identity) ([]store.CatalogRequest, error) {
	if id.Has(RoleCatalog) || id.Has(RoleSecOps) {
		return s.Store.ListCatalogRequests(ctx, "")
	}
	return s.Store.ListCatalogRequests(ctx, id.Email)
}

func (s *Server) maintainerRequest(ctx context.Context, id Identity, idStr string) (store.CatalogRequest, error) {
	if !id.Has(RoleCatalog) {
		return store.CatalogRequest{}, problem(http.StatusForbidden, "catalog maintainer role required")
	}
	n, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		return store.CatalogRequest{}, problem(http.StatusNotFound, "catalog request not found")
	}
	c, err := s.Store.GetCatalogRequest(ctx, n)
	if errors.Is(err, store.ErrNotFound) {
		return c, problem(http.StatusNotFound, "catalog request not found")
	}
	return c, err
}

// CatalogSpec returns the YAML that `forge-scaffold new -spec` takes.
func (s *Server) CatalogSpec(ctx context.Context, id Identity, idStr string) ([]byte, string, error) {
	c, err := s.maintainerRequest(ctx, id, idStr)
	if err != nil {
		return nil, "", err
	}
	b, err := yaml.Marshal(s.scaffoldRequest(c))
	if err != nil {
		return nil, "", err
	}
	s.audit(ctx, id, "catalog-spec-export", "", map[string]any{"catalogRequest": c.ID})
	return append([]byte("# forge-scaffold new -spec <this file> [-pr]\n"), b...), c.ModuleID, nil
}

var catalogStatuses = []string{"open", "scaffolded", "added", "rejected"}

func (s *Server) SetCatalogStatus(ctx context.Context, id Identity, idStr, status, prURL, note string) error {
	c, err := s.maintainerRequest(ctx, id, idStr)
	if err != nil {
		return err
	}
	if !slices.Contains(catalogStatuses, status) {
		return problem(http.StatusBadRequest, "status must be one of %s", strings.Join(catalogStatuses, ", "))
	}
	if prURL != "" {
		if u, err := url.Parse(prURL); err != nil || u.Scheme != "https" || u.Host == "" {
			return problem(http.StatusBadRequest, "PR link must be an https URL")
		}
	}
	if status == "rejected" && strings.TrimSpace(note) == "" {
		return problem(http.StatusBadRequest, "a note is required to reject")
	}
	if err := s.Store.UpdateCatalogRequest(ctx, c.ID, status, prURL, strings.TrimSpace(note), id.Email); err != nil {
		return err
	}
	s.audit(ctx, id, "catalog-request-"+status, "", map[string]any{"catalogRequest": c.ID, "pr": prURL, "note": note})
	return nil
}

// ---- JSON ------------------------------------------------------------------------

func (s *Server) catalogRoutes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/catalog/requests", s.authed(func(w http.ResponseWriter, r *http.Request, id Identity) {
		var in CatalogRequestInput
		if !decodeJSON(w, r, &in, maxJSONBody) {
			return
		}
		n, err := s.SubmitCatalogRequest(r.Context(), id, in)
		s.writeResult(w, err, http.StatusCreated, map[string]any{"id": n})
	}))
	mux.Handle("GET /api/v1/catalog/requests", s.authed(func(w http.ResponseWriter, r *http.Request, id Identity) {
		list, err := s.ListCatalogRequests(r.Context(), id)
		s.writeResult(w, err, http.StatusOK, list)
	}))
	mux.Handle("GET /api/v1/catalog/requests/{id}/spec", s.authed(func(w http.ResponseWriter, r *http.Request, id Identity) {
		b, module, err := s.CatalogSpec(r.Context(), id, r.PathValue("id"))
		if err != nil {
			s.writeResult(w, err, 0, nil)
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("Content-Disposition", `attachment; filename="`+module+`.forge-spec.yaml"`)
		w.Write(b) // #nosec G705,G104 -- served as attachment with application/yaml, not rendered as HTML; write/flush to client or in-memory writer; error not actionable
	}))
	mux.Handle("POST /api/v1/catalog/requests/{id}/status", s.authed(func(w http.ResponseWriter, r *http.Request, id Identity) {
		var body struct {
			Status string `json:"status"`
			PRURL  string `json:"prUrl"`
			Note   string `json:"note"`
		}
		if !decodeJSON(w, r, &body, maxJSONBody) {
			return
		}
		s.writeResult(w, s.SetCatalogStatus(r.Context(), id, r.PathValue("id"), body.Status, body.PRURL, body.Note), http.StatusAccepted, nil)
	}))

	// Portal.
	mux.Handle("GET /catalog", s.page(s.pageCatalog))
	mux.Handle("POST /catalog", s.page(func(w http.ResponseWriter, r *http.Request, id Identity) {
		in := CatalogRequestInput{
			ToolName: r.PostFormValue("toolName"), ModuleID: r.PostFormValue("moduleId"), Version: r.PostFormValue("version"),
			Homepage: r.PostFormValue("homepage"), Roles: r.PostForm["roles"], Justification: r.PostFormValue("justification"),
		}
		if _, err := s.SubmitCatalogRequest(r.Context(), id, in); err != nil {
			var p *Problem
			if errors.As(err, &p) {
				s.renderCatalog(w, r, id, p.Code, in, p.Msg)
				return
			}
			s.renderErr(w, r, id, err)
			return
		}
		http.Redirect(w, r, "/catalog", http.StatusSeeOther)
	}))
	mux.Handle("POST /catalog/{id}/status", s.page(func(w http.ResponseWriter, r *http.Request, id Identity) {
		err := s.SetCatalogStatus(r.Context(), id, r.PathValue("id"), r.PostFormValue("status"), strings.TrimSpace(r.PostFormValue("prUrl")), r.PostFormValue("note"))
		if err != nil {
			s.renderErr(w, r, id, err)
			return
		}
		http.Redirect(w, r, "/catalog", http.StatusSeeOther)
	}))
}

type catalogView struct {
	Requests     []store.CatalogRequest
	Roles        []string
	Form         CatalogRequestInput
	Message      string
	Maintainer   bool
	Statuses     []string
	ExistingMods int
}

func (s *Server) renderCatalog(w http.ResponseWriter, r *http.Request, id Identity, code int, form CatalogRequestInput, msg string) {
	list, err := s.ListCatalogRequests(r.Context(), id)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	var roles []string
	for _, ro := range s.Catalog.Roles {
		if ro.Disabled == "" {
			roles = append(roles, ro.ID)
		}
	}
	s.render(w, r, id, code, "catalog", "Software catalog", catalogView{
		Requests: list, Roles: roles, Form: form, Message: msg, Maintainer: id.Has(RoleCatalog),
		Statuses: catalogStatuses, ExistingMods: len(s.Catalog.Modules),
	})
}

func (s *Server) pageCatalog(w http.ResponseWriter, r *http.Request, id Identity) {
	s.renderCatalog(w, r, id, http.StatusOK, CatalogRequestInput{Roles: []string{"developer"}}, "")
}
