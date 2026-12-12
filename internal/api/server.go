// Package api is forge-api's HTTP surface: catalog, preview, submit, status,
// approvals, lease extension, and the host callback endpoint.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
	"github.com/WillemKlopper87/secops-vm-forge/internal/callbacktoken"
	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/policy"
	"github.com/WillemKlopper87/secops-vm-forge/internal/store"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

// ArtifactStore receives files uploaded by hosts (see internal/artifacts).
type ArtifactStore interface {
	Put(ctx context.Context, requestID, name string, r io.Reader) error
}

type Server struct {
	Catalog     *catalog.Catalog
	Images      imagereg.Registry
	Policy      *policy.Engine
	Store       store.Store
	Workflows   Workflows
	Artifacts   ArtifactStore
	Auth        Authenticator
	CallbackKey []byte
	Quota       func(owner string) policy.Quota // limits; usage is filled from Store
	SSH         SSHSigner                       // optional; nil disables certificate renewal
	Log         *slog.Logger
	Now         func() time.Time

	adminMu sync.Mutex // serializes user-account changes (accounts.go)
}

const maxJSONBody = 1 << 20      // 1 MiB for user requests
const maxCallbackBody = 64 << 20 // ARF files can be large

// RouteProvider is implemented by authenticators with their own endpoints
// (OIDC login/callback/logout).
type RouteProvider interface{ Routes(*http.ServeMux) }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }) // #nosec G104 -- write/flush to client or in-memory writer; error not actionable

	mux.Handle("GET /api/v1/me", s.authed(s.me))
	mux.Handle("GET /api/v1/catalog", s.authed(s.getCatalog))
	mux.Handle("POST /api/v1/requests/preview", s.authed(s.preview))
	mux.Handle("POST /api/v1/requests", s.authed(s.submit))
	mux.Handle("GET /api/v1/requests", s.authed(s.list))
	mux.Handle("GET /api/v1/approvals", s.authed(s.approvals))
	mux.Handle("GET /api/v1/requests/{id}", s.authed(s.status))
	mux.Handle("GET /api/v1/requests/{id}/audit", s.authed(s.auditLog))
	mux.Handle("GET /api/v1/requests/{id}/compliance", s.authed(s.complianceStatus))
	mux.Handle("POST /api/v1/requests/{id}/approval", s.authed(s.approve))
	mux.Handle("POST /api/v1/requests/{id}/quarantine", s.authed(s.quarantineDecision))
	mux.Handle("POST /api/v1/requests/{id}/lease", s.authed(s.extendLease))
	mux.Handle("POST /api/v1/requests/{id}/ssh-cert", s.authed(s.sshCert))

	// Called by the VM; authenticated by the one-time callback token, not OIDC.
	mux.HandleFunc("POST /api/v1/callback/{id}", s.callback)
	// Weekly compliance reports from the VM; authenticated by its report secret.
	mux.HandleFunc("POST /api/v1/compliance/{id}", s.compliance)

	if rp, ok := s.Auth.(RouteProvider); ok {
		rp.Routes(mux)
	}
	s.portalRoutes(mux)
	s.catalogRoutes(mux)
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
			"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, id Identity)

func (s *Server) authed(h authedHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := s.Auth.Identify(r)
		switch {
		case errors.Is(err, ErrCSRF), errors.Is(err, ErrNotEntitled):
			writeErr(w, http.StatusForbidden, err.Error())
		case err != nil:
			writeErr(w, http.StatusUnauthorized, "authentication required")
		default:
			h(w, r, id)
		}
	})
}

// writeResult renders a service error: *Problem with its status, anything
// else as a logged 500.
func (s *Server) writeResult(w http.ResponseWriter, err error, okCode int, v any) {
	var p *Problem
	switch {
	case err == nil:
		if v == nil {
			w.WriteHeader(okCode)
			return
		}
		writeJSON(w, okCode, v)
	case errors.As(err, &p):
		writeJSON(w, p.Code, p)
	default:
		s.internal(w, err)
	}
}

// ---- JSON handlers -----------------------------------------------------------

func (s *Server) me(w http.ResponseWriter, _ *http.Request, id Identity) {
	writeJSON(w, http.StatusOK, map[string]any{"email": id.Email, "name": id.Name, "team": id.Team, "teams": id.Teams,
		"approverFor": id.ApproverFor, "roles": id.Roles, "linuxUser": manifest.LinuxUsername(id.Email)})
}

func (s *Server) getCatalog(w http.ResponseWriter, _ *http.Request, _ Identity) {
	writeJSON(w, http.StatusOK, s.Catalog)
}

func (s *Server) preview(w http.ResponseWriter, r *http.Request, id Identity) {
	var spec manifest.Spec
	if !decodeJSON(w, r, &spec, maxJSONBody) {
		return
	}
	p, ok, err := s.Evaluate(r.Context(), id, spec, "req-preview")
	code := http.StatusOK
	switch {
	case err != nil:
		s.internal(w, err)
		return
	case len(p.Errors) > 0:
		code = http.StatusUnprocessableEntity
	case !ok:
		code = http.StatusForbidden
	}
	writeJSON(w, code, p)
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request, id Identity) {
	var spec manifest.Spec
	if !decodeJSON(w, r, &spec, maxJSONBody) {
		return
	}
	reqID, p, err := s.Submit(r.Context(), id, spec)
	s.writeResult(w, err, http.StatusCreated, map[string]any{"requestId": reqID, "approvalTier": p.Decision.Tier, "yaml": p.YAML})
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, id Identity) {
	recs, err := s.List(r.Context(), id, r.URL.Query().Get("active") == "true")
	s.writeResult(w, err, http.StatusOK, recs)
}

func (s *Server) approvals(w http.ResponseWriter, r *http.Request, id Identity) {
	recs, err := s.PendingApprovals(r.Context(), id)
	s.writeResult(w, err, http.StatusOK, recs)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request, id Identity) {
	rec, err := s.Visible(r.Context(), id, r.PathValue("id"))
	if err != nil {
		s.writeResult(w, err, 0, nil)
		return
	}
	st, err := s.Workflows.Status(r.Context(), rec.RequestID)
	s.writeResult(w, err, http.StatusOK, st)
}

func (s *Server) auditLog(w http.ResponseWriter, r *http.Request, id Identity) {
	rec, err := s.Visible(r.Context(), id, r.PathValue("id"))
	if err != nil {
		s.writeResult(w, err, 0, nil)
		return
	}
	log, err := s.Store.AuditLog(r.Context(), rec.RequestID)
	s.writeResult(w, err, http.StatusOK, log)
}

func (s *Server) approve(w http.ResponseWriter, r *http.Request, id Identity) {
	var body struct {
		Approved bool   `json:"approved"`
		Reason   string `json:"reason"`
	}
	if !decodeJSON(w, r, &body, maxJSONBody) {
		return
	}
	s.writeResult(w, s.Decide(r.Context(), id, r.PathValue("id"), body.Approved, body.Reason), http.StatusAccepted, nil)
}

func (s *Server) quarantineDecision(w http.ResponseWriter, r *http.Request, id Identity) {
	var body struct {
		Action string `json:"action"`
	}
	if !decodeJSON(w, r, &body, maxJSONBody) {
		return
	}
	s.writeResult(w, s.QuarantineDecision(r.Context(), id, r.PathValue("id"), body.Action), http.StatusAccepted, nil)
}

func (s *Server) extendLease(w http.ResponseWriter, r *http.Request, id Identity) {
	var body struct {
		Days int `json:"days"`
	}
	if !decodeJSON(w, r, &body, maxJSONBody) {
		return
	}
	s.writeResult(w, s.ExtendLease(r.Context(), id, r.PathValue("id"), body.Days), http.StatusAccepted, nil)
}

func (s *Server) sshCert(w http.ResponseWriter, r *http.Request, id Identity) {
	var body struct {
		PublicKey string `json:"publicKey"`
	}
	if !decodeJSON(w, r, &body, maxJSONBody) {
		return
	}
	res, err := s.IssueCert(r.Context(), id, r.PathValue("id"), body.PublicKey)
	s.writeResult(w, err, http.StatusOK, res)
}

// CallbackBody is sent by forge-agent at the end of bootstrap.
type CallbackBody struct {
	AnsibleRC   int    `json:"ansibleRc"`
	BaselineB64 string `json:"baseline"` // JSON baseline, base64
	ARFB64      string `json:"arf"`      // OpenSCAP ARF XML, base64
	BaselineSHA string `json:"baselineSha256"`
	// SHA-256 (hex) of the secret the VM generated for its weekly
	// compliance reports; optional (older agents send none).
	ReportKeySHA string `json:"reportKeySha256,omitempty"`
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || callbacktoken.Verify(s.CallbackKey, tok, id, s.now()) != nil {
		writeErr(w, http.StatusUnauthorized, "invalid callback token")
		return
	}
	var body CallbackBody
	if !decodeJSON(w, r, &body, maxCallbackBody) {
		return
	}
	arf, err1 := base64.StdEncoding.DecodeString(body.ARFB64)
	baseline, err2 := base64.StdEncoding.DecodeString(body.BaselineB64)
	if err1 != nil || err2 != nil || len(arf) == 0 {
		writeErr(w, http.StatusBadRequest, "arf and baseline must be non-empty base64")
		return
	}
	if body.ReportKeySHA != "" && !sha256HexRe.MatchString(body.ReportKeySHA) {
		writeErr(w, http.StatusBadRequest, "reportKeySha256 must be 64 lowercase hex characters")
		return
	}
	// One callback per request, bound to its content: the first body is
	// recorded by digest; the same body again (the host retrying after an
	// error on our side) is delivered again, which is harmless because the
	// files are identical and the workflow takes only the first signal. A
	// different body is refused, so evidence can't be swapped afterwards.
	canon := fmt.Sprintf("%d|%d:%s|%d:%s|%d:%s", body.AnsibleRC, len(body.BaselineSHA), body.BaselineSHA, len(body.ARFB64), body.ARFB64, len(body.BaselineB64), body.BaselineB64)
	if body.ReportKeySHA != "" { // appended only when present: older digests stay valid
		canon += "|report:" + body.ReportKeySHA
	}
	digest := sha256.Sum256([]byte(canon))
	if err := s.Store.ConsumeCallback(r.Context(), id, hex.EncodeToString(digest[:])); err != nil {
		writeErr(w, http.StatusConflict, "callback already received")
		return
	}
	// Server-owned context: a client disconnect must not leave the outcome unknown.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	if err := s.Artifacts.Put(ctx, id, "arf.xml", bytes.NewReader(arf)); err != nil {
		s.internal(w, err)
		return
	}
	if err := s.Artifacts.Put(ctx, id, "baseline.json", bytes.NewReader(baseline)); err != nil {
		s.internal(w, err)
		return
	}
	if err := s.Workflows.Signal(ctx, id, workflow.SignalCallback,
		activities.HostCallback{AnsibleRC: body.AnsibleRC, BaselineSHA256: body.BaselineSHA}); err != nil {
		s.internal(w, err)
		return
	}
	// The digest above binds the key, so a replayed callback can only
	// register the key the VM itself sent.
	resp := map[string]any{}
	if body.ReportKeySHA != "" {
		if err := s.Store.SetReportKey(ctx, id, body.ReportKeySHA); err != nil {
			s.internal(w, err)
			return
		}
		resp = map[string]any{"report": reportGrant(id)}
	}
	s.Log.Info("host callback", "request", id, "ansibleRc", body.AnsibleRC, "remote", r.RemoteAddr)
	writeJSON(w, http.StatusAccepted, resp)
}

// ---- helpers ---------------------------------------------------------------

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	s.Log.Error("internal error", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	// A cross-site form or fetch without a CORS preflight cannot send this
	// content type, so JSON endpoints are not reachable as "simple" requests.
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
