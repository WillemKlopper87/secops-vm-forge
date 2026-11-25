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
	"join": strings.Join,
	// sq quotes a value for a POSIX shell single-quoted context.
	"sq": func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" },
}).Parse(userdataTmpl))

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
