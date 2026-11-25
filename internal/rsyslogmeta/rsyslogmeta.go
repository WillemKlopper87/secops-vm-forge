// Package rsyslogmeta renders the rsyslog template that stamps Forge metadata
// onto forwarded events. The golden image ships a placeholder rendering
// (infra/ansible/roles/forge_siem_forwarder/files/rsyslog-meta.conf);
// forge-agent rewrites it at provisioning time.
package rsyslogmeta

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
)

// Keys are the metadata fields every event carries.
var Keys = []string{"forge_distro", "forge_owner", "forge_request_id", "forge_role", "forge_target"}

// Render produces the template body (without a header comment).
func Render(meta map[string]string) []byte {
	var buf bytes.Buffer
	buf.WriteString(`template(name="ForgeJSON" type="list" option.jsonf="on") {` + "\n")
	for _, p := range [][2]string{
		{"@timestamp", `timereported" dateFormat="rfc3339`},
		{"host", "hostname"},
		{"program", "programname"},
		{"facility", "syslogfacility-text"},
		{"severity", "syslogseverity-text"},
		{"message", "msg"},
	} {
		fmt.Fprintf(&buf, "  property(outname=%q name=\"%s\" format=\"jsonf\")\n", p[0], p[1])
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&buf, "  constant(outname=%q value=%s format=\"jsonf\")\n", k, Quote(meta[k]))
	}
	buf.WriteString("}\n")
	return buf.Bytes()
}

// Quote produces a RainerScript double-quoted string, dropping control characters.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// Placeholder is what the golden image ships before provisioning.
func Placeholder() []byte {
	m := map[string]string{}
	for _, k := range Keys {
		m[k] = "unprovisioned"
	}
	return Render(m)
}
