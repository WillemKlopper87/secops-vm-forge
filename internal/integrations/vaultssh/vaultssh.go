// Package vaultssh signs user SSH certificates with HashiCorp Vault's SSH
// secrets engine and implements activities.AccessIssuer.
//
// Vault setup (mount "ssh-client-signer", role "forge-user", signing-only
// policy): run scripts/vault-ssh-ca.sh as a Vault admin.
//
// Images trust the CA via TrustedUserCAKeys and map principals with
// AuthorizedPrincipalsFile; the only principal Forge requests is
// manifest.CertPrincipal, "<user>@<request-id>", so a certificate logs in
// to the owner's account on that one VM and nowhere else.
package vaultssh

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
	"github.com/WillemKlopper87/secops-vm-forge/internal/integrations/httpx"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
)

var safeName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// principalRE matches manifest.CertPrincipal output. No commas: Vault reads
// valid_principals as a comma-separated list.
var principalRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}@req-[a-z0-9-]{1,64}$`)

type Signer struct {
	Addr  string // https://vault.internal:8200
	Mount string // ssh-client-signer
	Role  string // forge-user
	Token string // worker/API Vault token (AppRole login recommended)
	TTL   time.Duration
	HTTP  *http.Client
}

type Cert struct {
	Certificate string    `json:"certificate"`
	Principal   string    `json:"principal"`
	ValidBefore time.Time `json:"validBefore"`
}

// certClockSkew allows for the Forge and Vault clocks drifting apart.
const certClockSkew = 5 * time.Minute

// Sign signs pubKey for exactly one principal. portForwarding adds the
// permit-port-forwarding extension (needed for VS Code Remote-SSH and the
// developer role's documented SSH-forwarding exception).
func (s *Signer) Sign(ctx context.Context, pubKey, principal string, portForwarding bool) (Cert, error) {
	if !safeName.MatchString(s.Mount) || !safeName.MatchString(s.Role) {
		return Cert{}, errors.New("vaultssh: invalid mount/role name")
	}
	if !principalRE.MatchString(principal) {
		return Cert{}, fmt.Errorf("vaultssh: principal %q is not <user>@<request-id>", principal)
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubKey)); err != nil {
		return Cert{}, errors.New("vaultssh: not a valid OpenSSH public key")
	}
	if strings.HasPrefix(strings.TrimSpace(pubKey), "ssh-rsa ") {
		if k, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(pubKey)); k != nil {
			if ck, ok := k.(ssh.CryptoPublicKey); ok {
				if rk, ok := ck.CryptoPublicKey().(interface{ Size() int }); ok && rk.Size() < 256 {
					return Cert{}, errors.New("vaultssh: RSA keys must be at least 2048 bits")
				}
			}
		}
	}
	ttl := s.TTL
	if ttl == 0 {
		ttl = 8 * time.Hour
	}
	ext := map[string]string{"permit-pty": ""}
	if portForwarding {
		ext["permit-port-forwarding"] = ""
	}
	body := map[string]any{
		"public_key":       pubKey,
		"valid_principals": principal,
		"cert_type":        "user",
		"ttl":              ttl.String(),
		"extensions":       ext,
	}
	u := fmt.Sprintf("%s/v1/%s/sign/%s", strings.TrimRight(s.Addr, "/"), url.PathEscape(s.Mount), url.PathEscape(s.Role))
	req, err := httpx.JSONRequest(ctx, http.MethodPost, u, body)
	if err != nil {
		return Cert{}, err
	}
	req.Header.Set("X-Vault-Token", s.Token)
	var res struct {
		Data struct {
			SignedKey string `json:"signed_key"`
		} `json:"data"`
	}
	if err := httpx.Do(s.HTTP, req, &res); err != nil {
		return Cert{}, fmt.Errorf("vault sign: %w", err)
	}

	// Defence in depth: never hand out a certificate broader than requested,
	// even if the Vault role is misconfigured.
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(res.Data.SignedKey))
	if err != nil {
		return Cert{}, fmt.Errorf("vault returned an unparsable certificate: %w", err)
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return Cert{}, errors.New("vault returned something other than a user certificate")
	}
	if !slices.Equal(cert.ValidPrincipals, []string{principal}) {
		return Cert{}, fmt.Errorf("vault certificate principals %v, want [%s]", cert.ValidPrincipals, principal)
	}
	for k := range cert.Permissions.Extensions {
		if _, want := ext[k]; !want {
			return Cert{}, fmt.Errorf("vault certificate has unrequested extension %s", k)
		}
	}
	// Nor one that lives longer than asked: a role with a large max_ttl, or a
	// "forever" certificate, would outlive the lease and its revocation.
	latest := time.Now().Add(ttl + certClockSkew)
	if cert.ValidBefore == ssh.CertTimeInfinity || cert.ValidBefore > uint64(latest.Unix()) { // #nosec G115 -- value is bounded and non-negative here, no overflow
		return Cert{}, fmt.Errorf("vault certificate is valid for longer than the requested %s", ttl)
	}
	return Cert{
		Certificate: strings.TrimSpace(res.Data.SignedKey),
		Principal:   principal,
		ValidBefore: time.Unix(int64(cert.ValidBefore), 0).UTC(), // #nosec G115 -- bounded by the lifetime check above
	}, nil
}

// PortForwardingFor says whether a role's certificates may forward ports.
func PortForwardingFor(role string) bool { return role == "developer" || role == "workstation" }

// Issuer adapts Signer to activities.AccessIssuer.
type Issuer struct {
	Signer     *Signer
	BastionFor func(manifest.Resolved) string // e.g. returns "bastion.internal"
}

func (i Issuer) Issue(ctx context.Context, r manifest.Resolved, vm activities.VMInfo) (activities.AccessInfo, error) {
	user := r.Resolution.LinuxUser
	principal := manifest.CertPrincipal(user, r.Metadata.RequestID)
	jump := ""
	if i.BastionFor != nil {
		if b := i.BastionFor(r); b != "" {
			jump = " -J " + b
		}
	}
	info := activities.AccessInfo{
		Method:    "ssh-cert",
		Principal: principal,
		Detail:    fmt.Sprintf("ssh%s %s@%s (or: forgectl ssh %s)", jump, user, vm.FQDN, r.Metadata.RequestID),
	}
	if r.Spec.Role == "workstation" {
		info.Detail += fmt.Sprintf("; desktop: ssh%s -L 3389:127.0.0.1:3389 %s@%s forge-rdp-password, then RDP to localhost:3389",
			jump, user, vm.FQDN)
	}
	if r.Spec.SSHPublicKey == "" {
		info.Detail = "no key on the request: run `forgectl ssh " + r.Metadata.RequestID + "` to get a certificate"
		return info, nil
	}
	c, err := i.Signer.Sign(ctx, r.Spec.SSHPublicKey, principal, PortForwardingFor(r.Spec.Role))
	if err != nil {
		return activities.AccessInfo{}, err
	}
	info.Certificate, info.ExpiresAt = c.Certificate, c.ValidBefore
	return info, nil
}
