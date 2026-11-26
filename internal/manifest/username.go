package manifest

import (
	"regexp"
	"slices"
	"strings"
)

var userUnsafe = regexp.MustCompile(`[^a-z0-9_-]+`)

// Names that already exist on images or would be confusing as login names.
var reservedUsers = []string{
	"root", "admin", "administrator", "daemon", "bin", "sys", "sync", "nobody",
	"ubuntu", "rocky", "ec2-user", "centos", "sshd", "syslog", "systemd", "forge",
}

// LinuxUsername derives the owner's VM account from their email, e.g.
// "A.van.der.Merwe@corp.io" -> "a-van-der-merwe". The result is a valid,
// portable Linux username (lowercase, starts with a letter, <= 32 chars).
// Different emails can map to the same name (a.lice@ and a-lice@), so the
// username alone never authorizes a login: see CertPrincipal.
func LinuxUsername(owner string) string {
	local, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(owner)), "@")
	u := strings.Trim(userUnsafe.ReplaceAllString(local, "-"), "-_")
	if u == "" || u[0] < 'a' || u[0] > 'z' {
		u = "u-" + u
	}
	if slices.Contains(reservedUsers, u) {
		u = "u-" + u
	}
	if len(u) > 32 {
		u = strings.TrimRight(u[:32], "-_")
	}
	return u
}

// CertPrincipal is the only principal in an SSH certificate Forge issues, and
// the only line in /etc/ssh/auth_principals/<user> on that VM. Binding it to
// the request ID means a certificate opens exactly one VM: two owners whose
// emails map to the same username, or a leaked certificate, cannot reach any
// other host.
func CertPrincipal(linuxUser, requestID string) string { return linuxUser + "@" + requestID }
