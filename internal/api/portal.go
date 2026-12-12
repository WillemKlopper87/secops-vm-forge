package api

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

//go:embed web/templates/*.html
var templateFS embed.FS

//go:embed web/static
var staticFS embed.FS

var pages = func() map[string]*template.Template {
	funcs := template.FuncMap{
		"ts": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"join": strings.Join,
		"has":  slices.Contains[[]string],
	}
	out := map[string]*template.Template{}
	for _, name := range []string{"requests", "new", "detail", "fleet", "catalog", "error", "login", "register", "mfa", "account", "users", "user", "baseline"} {
		out[name] = template.Must(template.New("layout.html").Funcs(funcs).
			ParseFS(templateFS, "web/templates/layout.html", "web/templates/"+name+".html"))
	}
	return out
}()

type pageData struct {
	Title string
	User  Identity
	CSRF  string
	Local bool // local accounts: show account links
	Data  any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, id Identity, code int, page, title string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := pages[page].Execute(w, pageData{Title: title, User: id, CSRF: s.Auth.CSRFToken(r), Local: s.local() != nil, Data: data}); err != nil {
		s.Log.Error("render", "page", page, "err", err)
	}
}

func (s *Server) renderErr(w http.ResponseWriter, r *http.Request, id Identity, err error) {
	var p *Problem
	if errors.As(err, &p) {
		s.render(w, r, id, p.Code, "error", "Error", p.Msg)
		return
	}
	s.Log.Error("portal", "err", err)
	s.render(w, r, id, http.StatusInternalServerError, "error", "Error", "Something went wrong. It has been logged.")
}

// page authenticates browser requests; unauthenticated users go to login.
func (s *Server) page(h authedHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := s.Auth.Identify(r)
		switch {
		case err == nil:
			h(w, r, id)
		case errors.Is(err, ErrUnauthenticated):
			if _, isOIDC := s.Auth.(RouteProvider); isOIDC && r.Method == http.MethodGet {
				http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
				return
			}
			s.render(w, r, Identity{}, http.StatusUnauthorized, "error", "Sign in", "Please sign in.")
		default: // CSRF, not entitled
			s.render(w, r, Identity{}, http.StatusForbidden, "error", "Forbidden", err.Error())
		}
	})
}

func (s *Server) portalRoutes(mux *http.ServeMux) {
	static, _ := fs.Sub(staticFS, "web/static")
	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(static)))
	mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fileServer.ServeHTTP(w, r)
	}))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/requests", http.StatusFound)
	})
	mux.Handle("GET /requests", s.page(s.pageRequests))
	mux.Handle("GET /requests/new", s.page(s.pageNew))
	mux.Handle("POST /requests", s.page(s.pageSubmit))
	mux.Handle("GET /requests/{id}", s.page(s.pageDetail))
	mux.Handle("GET /requests/{id}/events", s.page(s.pageEvents))
	mux.Handle("POST /requests/{id}/decision", s.page(s.pageDecision))
	mux.Handle("POST /requests/{id}/quarantine", s.page(s.pageQuarantine))
	mux.Handle("POST /requests/{id}/lease", s.page(s.pageLease))
	mux.Handle("GET /fleet", s.page(s.pageFleet))
	mux.Handle("GET /baseline", s.page(s.pageBaseline))
	s.accountRoutes(mux)
}

// ---- list ---------------------------------------------------------------------

type row struct {
	store.Record
	State workflow.State
	Stage workflow.Stage
}

func (s *Server) rows(r *http.Request, recs []store.Record, max int) []row {
	out := make([]row, 0, min(len(recs), max))
	for _, rec := range recs[:min(len(recs), max)] {
		rw := row{Record: rec}
		if st, err := s.Workflows.Status(r.Context(), rec.RequestID); err == nil {
			rw.State, rw.Stage = st.State, st.Stage
		}
		out = append(out, rw)
	}
	return out
}

func (s *Server) pageRequests(w http.ResponseWriter, r *http.Request, id Identity) {
	mine, err := s.Store.List(r.Context(), store.Filter{Owner: id.Email, Limit: 50})
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	pending, err := s.PendingApprovals(r.Context(), id)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	s.render(w, r, id, http.StatusOK, "requests", "Requests", map[string]any{
		"Mine": s.rows(r, mine, 50), "Pending": s.rows(r, pending, 50),
	})
}

// ---- new request ---------------------------------------------------------------

type formView struct {
	Catalog *catalog.Catalog
	Spec    manifest.Spec
	Errors  manifest.ValidationErrors
	Message string
}

func (f formView) Checked(module string) bool {
	return slices.ContainsFunc(f.Spec.Modules, func(m manifest.ModuleRef) bool { return m.ID == module })
}

func (f formView) FieldError(field string) string {
	for _, e := range f.Errors {
		if e.Field == field || strings.HasPrefix(e.Field, field+"[") {
			return e.Msg
		}
	}
	return ""
}

func (s *Server) pageNew(w http.ResponseWriter, r *http.Request, id Identity) {
	def := manifest.Spec{Distro: s.Catalog.Distros[0].ID, Target: s.Catalog.Targets[0].ID, Role: "developer",
		ComputeProfile: s.Catalog.ComputeProfiles[0].ID, LeaseDays: s.Catalog.LeaseDays[0]}
	s.render(w, r, id, http.StatusOK, "new", "New VM", formView{Catalog: s.Catalog, Spec: def})
}

func specFromForm(r *http.Request) manifest.Spec {
	lease, _ := strconv.Atoi(r.PostFormValue("leaseDays"))
	sp := manifest.Spec{
		Hostname:       strings.TrimSpace(r.PostFormValue("hostname")),
		Distro:         r.PostFormValue("distro"),
		Target:         r.PostFormValue("target"),
		ComputeProfile: r.PostFormValue("computeProfile"),
		LeaseDays:      lease,
		Role:           r.PostFormValue("role"),
		TicketRef:      strings.TrimSpace(r.PostFormValue("ticketRef")),
		CostCenter:     strings.TrimSpace(r.PostFormValue("costCenter")),
		SSHPublicKey:   strings.TrimSpace(r.PostFormValue("sshPublicKey")),
	}
	for _, m := range r.PostForm["module"] {
		sp.Modules = append(sp.Modules, manifest.ModuleRef{ID: m})
	}
	return sp
}

func (s *Server) pageSubmit(w http.ResponseWriter, r *http.Request, id Identity) {
	// The form was already parsed (and size-limited to 10 MB by net/http) during CSRF checks.
	if err := r.ParseForm(); err != nil {
		s.render(w, r, id, http.StatusBadRequest, "error", "Error", "Invalid form.")
		return
	}
	spec := specFromForm(r)
	reqID, _, err := s.Submit(r.Context(), id, spec)
	var p *Problem
	if errors.As(err, &p) {
		msg := p.Msg
		if p.Decision != nil && len(p.Decision.Deny) > 0 {
			msg = "Denied by policy: " + strings.Join(p.Decision.Deny, "; ")
		}
		s.render(w, r, id, p.Code, "new", "New VM", formView{Catalog: s.Catalog, Spec: spec, Errors: p.Errors, Message: msg})
		return
	}
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	http.Redirect(w, r, "/requests/"+url.PathEscape(reqID), http.StatusSeeOther)
}

// ---- detail + live updates -----------------------------------------------------

var stageOrder = []struct {
	Stage workflow.Stage
	Label string
}{
	{workflow.StageApproval, "Approval"},
	{workflow.StageCommit, "Commit manifest"},
	{workflow.StageInfra, "OpenTofu VM"},
	{workflow.StageOverlay, "Overlay & callback"},
	{workflow.StageFalcon, "CrowdStrike AID"},
	{workflow.StageSIEM, "SIEM nonce"},
	{workflow.StageCompliance, "CIS scan"},
	{workflow.StageHandover, "Handover"},
}

type stageView struct {
	Stage  string `json:"stage"`
	Label  string `json:"label"`
	Status string `json:"status"` // done | active | failed | pending
}

func stages(st workflow.Status) []stageView {
	cur := slices.IndexFunc(stageOrder, func(x struct {
		Stage workflow.Stage
		Label string
	}) bool {
		return x.Stage == st.Stage
	})
	if st.Stage == workflow.StageDone {
		cur = len(stageOrder)
	}
	failed := st.State == workflow.StateQuarantined || st.State == workflow.StateFailed ||
		st.State == workflow.StateRejected || st.State == workflow.StateDestroyed
	out := make([]stageView, len(stageOrder))
	for i, x := range stageOrder {
		v := stageView{Stage: string(x.Stage), Label: x.Label, Status: "pending"}
		switch {
		case i < cur:
			v.Status = "done"
		case i == cur && failed:
			v.Status = "failed"
		case i == cur:
			v.Status = "active"
		}
		out[i] = v
	}
	return out
}

type detailView struct {
	Record      store.Record
	Status      workflow.Status
	Stages      []stageView
	Audit       []store.AuditEvent
	Scan        *scanView // latest weekly compliance scan, if any
	CanDecide   bool
	CanSecOps   bool
	IsOwner     bool
	LeaseOption []int
}

func (s *Server) pageDetail(w http.ResponseWriter, r *http.Request, id Identity) {
	rec, err := s.Visible(r.Context(), id, r.PathValue("id"))
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	st, err := s.Workflows.Status(r.Context(), rec.RequestID)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	audit, _ := s.Store.AuditLog(r.Context(), rec.RequestID)
	var scan *scanView
	if c, err := s.Store.Compliance(r.Context(), []string{rec.RequestID}); err == nil {
		if got, ok := c[rec.RequestID]; ok {
			scan = newScanView(got, s.now())
		}
	}
	s.render(w, r, id, http.StatusOK, "detail", rec.Hostname, detailView{
		Record: rec, Status: st, Stages: stages(st), Audit: audit, Scan: scan,
		CanDecide:   st.State == workflow.StateWaiting && s.approvalError(id, rec) == nil,
		CanSecOps:   id.Has(RoleSecOps) && st.State == workflow.StateQuarantined,
		IsOwner:     rec.Owner == id.Email,
		LeaseOption: []int{30, 90, 180},
	})
}

type eventPayload struct {
	Status workflow.Status `json:"status"`
	Stages []stageView     `json:"stages"`
}

// pageEvents streams status changes as Server-Sent Events until the request
// reaches a terminal state (or 30 minutes pass; EventSource reconnects).
func (s *Server) pageEvents(w http.ResponseWriter, r *http.Request, id Identity) {
	rec, err := s.Visible(r.Context(), id, r.PathValue("id"))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(31 * time.Minute))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ctx := r.Context()
	deadline := time.After(30 * time.Minute)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var last []byte
	idle := 0
	for {
		st, err := s.Workflows.Status(ctx, rec.RequestID)
		if err == nil {
			b, _ := json.Marshal(eventPayload{Status: st, Stages: stages(st)})
			if string(b) != string(last) {
				fmt.Fprintf(w, "data: %s\n\n", b)
				last, idle = b, 0
			} else if idle++; idle%8 == 0 {
				fmt.Fprint(w, ": keepalive\n\n")
			}
			rc.Flush() // #nosec G104 -- write/flush to client or in-memory writer; error not actionable
			switch st.State {
			case workflow.StateReady, workflow.StateRejected, workflow.StateDestroyed, workflow.StateFailed:
				fmt.Fprint(w, "event: done\ndata: {}\n\n")
				rc.Flush() // #nosec G104 -- write/flush to client or in-memory writer; error not actionable
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-deadline:
			return
		case <-tick.C:
		}
	}
}

func (s *Server) back(w http.ResponseWriter, r *http.Request, id Identity, err error) {
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	http.Redirect(w, r, "/requests/"+url.PathEscape(r.PathValue("id")), http.StatusSeeOther)
}

func (s *Server) pageDecision(w http.ResponseWriter, r *http.Request, id Identity) {
	approved := r.PostFormValue("decision") == "approve"
	s.back(w, r, id, s.Decide(r.Context(), id, r.PathValue("id"), approved, strings.TrimSpace(r.PostFormValue("reason"))))
}

func (s *Server) pageQuarantine(w http.ResponseWriter, r *http.Request, id Identity) {
	s.back(w, r, id, s.QuarantineDecision(r.Context(), id, r.PathValue("id"), r.PostFormValue("action")))
}

func (s *Server) pageLease(w http.ResponseWriter, r *http.Request, id Identity) {
	days, _ := strconv.Atoi(r.PostFormValue("days"))
	s.back(w, r, id, s.ExtendLease(r.Context(), id, r.PathValue("id"), days))
}

// ---- fleet ---------------------------------------------------------------------

type fleetRow struct {
	row
	AID    string
	CIS    string
	Health *store.HostHealth
	Scan   *scanView
	Image  *imageView
}

// imageOldAfter matches the 90-day deprecation Packer sets on each AMI: a VM
// on an image this old has missed every rebuild since.
const imageOldAfter = 90 * 24 * time.Hour

// imageView is the image a VM was built from, as the fleet view shows it.
type imageView struct {
	Version string
	BuiltAt time.Time
	AgeDays int
	Old     bool   // older than imageOldAfter
	Newer   string // version of a newer registered image for the same distro and target, if any
}

// fleetImages looks up each VM's image and whether a newer one exists. VMs
// made before schema v8 (no image ref) or on an unregistered image get none.
func (s *Server) fleetImages(ctx context.Context, recs []store.Record) (map[string]*imageView, error) {
	lookup, ok := s.Images.(imagereg.Lookup)
	if !ok {
		return nil, nil
	}
	var refs []string
	for _, r := range recs {
		if r.ImageRef != "" && !slices.Contains(refs, r.ImageRef) {
			refs = append(refs, r.ImageRef)
		}
	}
	if len(refs) == 0 {
		return nil, nil
	}
	imgs, err := lookup.ByRefs(ctx, refs)
	if err != nil {
		return nil, err
	}
	now := s.now()
	latest := map[[2]string]imagereg.Image{}
	out := map[string]*imageView{}
	for ref, img := range imgs {
		key := [2]string{img.Distro, img.Target}
		l, seen := latest[key]
		if !seen {
			switch l, err = s.Images.Latest(ctx, img.Distro, img.Target); {
			case errors.Is(err, imagereg.ErrNoImage):
				l = imagereg.Image{}
			case err != nil:
				return nil, err
			}
			latest[key] = l
		}
		v := &imageView{Version: img.Version, BuiltAt: img.BuiltAt,
			AgeDays: int(now.Sub(img.BuiltAt).Hours() / 24), Old: now.Sub(img.BuiltAt) > imageOldAfter}
		if l.Ref != "" && l.Ref != ref && l.BuiltAt.After(img.BuiltAt) {
			v.Newer = l.Version
		}
		out[ref] = v
	}
	return out, nil
}

// scanStaleAfter: weekly timer + up to 3 h random delay + catch-up margin.
const scanStaleAfter = 9 * 24 * time.Hour

// scanView is the latest weekly compliance scan as the portal shows it.
type scanView struct {
	store.HostCompliance
	Stale bool // no report for longer than scanStaleAfter
}

// RebootNeeded: the last report said installed updates wait for a reboot.
func (v *scanView) RebootNeeded() bool { return v.RebootRequired != nil && *v.RebootRequired }

func newScanView(c store.HostCompliance, now time.Time) *scanView {
	return &scanView{HostCompliance: c, Stale: now.Sub(c.ScannedAt) > scanStaleAfter}
}

func (s *Server) pageFleet(w http.ResponseWriter, r *http.Request, id Identity) {
	recs, err := s.List(r.Context(), id, true)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	recs = recs[:min(len(recs), 200)]
	ids := make([]string, len(recs))
	for i, r := range recs {
		ids[i] = r.RequestID
	}
	health, err := s.Store.Health(r.Context(), ids)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	scans, err := s.Store.Compliance(r.Context(), ids)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	images, err := s.fleetImages(r.Context(), recs)
	if err != nil {
		s.renderErr(w, r, id, err)
		return
	}
	var out []fleetRow
	for _, rec := range recs {
		fr := fleetRow{row: row{Record: rec}, Image: images[rec.ImageRef]}
		if h, ok := health[rec.RequestID]; ok {
			fr.Health = &h
		}
		if c, ok := scans[rec.RequestID]; ok {
			fr.Scan = newScanView(c, s.now())
		}
		if st, err := s.Workflows.Status(r.Context(), rec.RequestID); err == nil {
			fr.State, fr.Stage, fr.AID = st.State, st.Stage, st.AID
			if st.CIS != nil {
				fr.CIS = fmt.Sprintf("%.1f%%", st.CIS.Percent)
			}
		}
		out = append(out, fr)
	}
	s.render(w, r, id, http.StatusOK, "fleet", "Fleet", out)
}
