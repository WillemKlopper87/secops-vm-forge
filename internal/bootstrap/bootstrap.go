// Package bootstrap renders cloud-init user-data for a resolved request.
// The VM pulls its own role overlay from a signed bundle (no inbound SSH from
// the control plane), proves telemetry with a nonce, and calls back.
package bootstrap

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"text/template"

	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
)

//go:embed userdata.tmpl
var userdataTmpl string

type Params struct {
	Resolved      manifest.Resolved
	Nonce         string
	CallbackURL   string // https://forge.internal/api/v1/callback/<request-id>
	CallbackToken string // short-lived, single use
	BundleURL     string // signed Ansible bundle (tar.gz + .sig alongside)
	BundleCommit  string
}

var tmpl = template.Must(template.New("userdata").Funcs(template.FuncMap{
	"json": func(v any) (string, error) {
		b, err := json.Marshal(v)
		return string(b), err
	},
	// y emits a YAML double-quoted scalar. A JSON string literal is valid
	// YAML double-quoted syntax, and escapes quotes, backslashes and newlines.
	"y": func(s string) (string, error) {
		b, err := json.Marshal(s)
		return string(b), err
	},
	"join":        strings.Join,
	"ansibleVars": AnsibleVars,
	// sq quotes a value for a POSIX shell single-quoted context.
	"sq": func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" },
}).Parse(userdataTmpl))

// AnsibleVars is the only data the provisioning playbook receives
// (`-e @/etc/forge/ansible-vars.json`). It holds server-controlled, validated
// fields only, never the requester's free text (ticket, cost center, key
// comment): Ansible before 2.19 templates extra-vars recursively, so any
// "{{ ... }}" reaching it would run as root on the VM. As a second line of
// defence it refuses to emit any Jinja delimiter at all.
func AnsibleVars(r manifest.Resolved) (string, error) {
	type mod struct {
		ID          string `json:"id"`
		AnsibleRole string `json:"ansibleRole"`
		Version     string `json:"version"`
	}
	mods := make([]mod, 0, len(r.Resolution.Modules))
	for _, m := range r.Resolution.Modules {
		mods = append(mods, mod{m.ID, m.AnsibleRole, m.Version})
	}
	v := map[string]any{
		"metadata": map[string]any{"requestId": r.Metadata.RequestID, "owner": r.Metadata.Owner},
		"spec":     map[string]any{"role": r.Spec.Role},
		"resolution": map[string]any{
			"linuxUser": r.Resolution.LinuxUser, "modules": mods,
			"overlay": r.Resolution.Overlay, "overlayVersion": r.Resolution.OverlayVersion,
			"oscapProfile": r.Resolution.OSCAPProfile, "oscapTailoring": r.Resolution.OSCAPTailoring,
			"ssgDatastream": r.Resolution.SSGDatastream,
		},
	}
	strs := []string{r.Metadata.RequestID, r.Metadata.Owner, r.Spec.Role, r.Resolution.LinuxUser,
		r.Resolution.Overlay, r.Resolution.OverlayVersion, r.Resolution.OSCAPProfile,
		r.Resolution.OSCAPTailoring, r.Resolution.SSGDatastream}
	for _, m := range mods {
		strs = append(strs, m.ID, m.AnsibleRole, m.Version)
	}
	for _, x := range strs {
		if strings.ContainsAny(x, "{}") {
			return "", fmt.Errorf("bootstrap: refusing template delimiter in Ansible var %q", x)
		}
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// Render produces #cloud-config user-data. Every interpolated value comes from
// the validated/resolved manifest or server-generated values, and is shell-quoted.
func Render(p Params) ([]byte, error) {
	if p.Nonce == "" || p.CallbackToken == "" || p.CallbackURL == "" {
		return nil, fmt.Errorf("bootstrap: nonce, callback URL and token are required")
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, p); err != nil {
		return nil, fmt.Errorf("render user-data: %w", err)
	}
	return buf.Bytes(), nil
}
