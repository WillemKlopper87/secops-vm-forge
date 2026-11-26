package api

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	RoleRequester = "requester"
	RoleApprover  = "approver"
	RoleSecOps    = "secops"
)

type Identity struct {
	Email       string
	Name        string
	Team        string   // primary team, stamped on new requests
	Teams       []string // all teams the user belongs to
	ApproverFor []string // teams whose requests this user may approve
	Roles       []string
	Via         string // "session", "bearer" or "dev"
}

func (i Identity) Has(role string) bool { return slices.Contains(i.Roles, role) }

// CanApprove reports whether the user may approve a team-lead-tier request
// for team. SecOps may approve anything.
func (i Identity) CanApprove(team string) bool {
	return i.Has(RoleSecOps) || slices.Contains(i.ApproverFor, team)
}

var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrNotEntitled     = errors.New("not entitled to use Forge")
	ErrCSRF            = errors.New("missing or invalid CSRF token")
)

// Authenticator resolves the caller. Unsafe methods authenticated by a
// browser session must also pass CSRF validation inside Identify.
type Authenticator interface {
	Identify(r *http.Request) (Identity, error)
	// CSRFToken returns the token pages embed in forms ("" when not cookie-based).
	CSRFToken(r *http.Request) string
}

// GroupMapping turns IdP group names into Forge entitlements:
//
//	<prefix>team-<team>      member of <team> (and requester)
//	<prefix>approver-<team>  may approve <team>'s team-lead-tier requests
//	<prefix>secops           security review, quarantine decisions, fleet view
//	<prefix>catalog          catalog maintainer: export "missing tool" specs, set status
//	<prefix>users            requester with no team ("" team)
type GroupMapping struct{ Prefix string }

func (g GroupMapping) Apply(id *Identity, groups []string) error {
	p := g.Prefix
	if p == "" {
		p = "forge-"
	}
	add := func(role string) {
		if !slices.Contains(id.Roles, role) {
			id.Roles = append(id.Roles, role)
		}
	}
	entitled := false
	for _, grp := range groups {
		name, ok := strings.CutPrefix(grp, p)
		if !ok {
			continue
		}
		switch {
		case name == "users":
			entitled = true
			add(RoleRequester)
		case name == "secops":
			entitled = true
			add(RoleSecOps)
		case name == "catalog":
			entitled = true
			add(RoleCatalog)
		case strings.HasPrefix(name, "team-") && len(name) > 5:
			entitled = true
			add(RoleRequester)
			if t := name[5:]; !slices.Contains(id.Teams, t) {
				id.Teams = append(id.Teams, t)
			}
		case strings.HasPrefix(name, "approver-") && len(name) > 9:
			entitled = true
			add(RoleApprover)
			if t := name[9:]; !slices.Contains(id.ApproverFor, t) {
				id.ApproverFor = append(id.ApproverFor, t)
			}
		}
	}
	if !entitled {
		return ErrNotEntitled
	}
	slices.Sort(id.Teams)
	if len(id.Teams) > 0 {
		id.Team = id.Teams[0]
	}
	return nil
}

// DevAuth trusts X-Forge-Dev-User / -Roles / -Teams headers (falling back to
// DefaultUser so a local browser works). cmd/forge-api only enables it on a
// loopback address. Never deploy it. Because any web page the developer
// visits can send requests to localhost, it refuses a non-loopback Host (DNS
// rebinding) and state-changing requests from another site.
type DevAuth struct {
	DefaultUser string
}

func (d DevAuth) Identify(r *http.Request) (Identity, error) {
	if !loopbackHost(r.Host) {
		return Identity{}, ErrUnauthenticated
	}
	if !safeMethod(r.Method) && !sameOrigin(r) {
		return Identity{}, ErrCSRF
	}
	user := r.Header.Get("X-Forge-Dev-User")
	if user == "" {
		user = d.DefaultUser
	}
	if user == "" {
		return Identity{}, ErrUnauthenticated
	}
	id := Identity{Email: user, Name: user, Via: "dev", Roles: []string{RoleRequester}}
	teams := r.Header.Get("X-Forge-Dev-Teams")
	if teams == "" {
		teams = "dev"
	}
	for t := range strings.SplitSeq(teams, ",") {
		if t = strings.TrimSpace(t); t != "" {
			id.Teams = append(id.Teams, t)
		}
	}
	id.Team = id.Teams[0]
	for ro := range strings.SplitSeq(r.Header.Get("X-Forge-Dev-Roles"), ",") {
		if ro = strings.TrimSpace(ro); ro != "" && !id.Has(ro) {
			id.Roles = append(id.Roles, ro)
		}
	}
	if id.Has(RoleApprover) {
		id.ApproverFor = id.Teams
	}
	return id, nil
}

func (DevAuth) CSRFToken(*http.Request) string { return "" }

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// loopbackHost reports whether a Host header names this machine.
func loopbackHost(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// sameOrigin rejects requests a browser marks as coming from another site.
// Non-browser clients (curl, forgectl, tests) send neither header.
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}
