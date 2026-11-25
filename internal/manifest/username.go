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
// The same value is the sole principal in the owner's SSH certificates, so
// a certificate only works where an account of that name exists.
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
