package catalog

import (
	"slices"
	"strings"
	"testing"
)

const base = `
version: v2026.12.1
distros:
  - id: a
    family: rhel
    minEvaluatedRules: 1
    oscapProfiles: {server: p}
    oscapValues: {var_x: one}
  - id: b
    family: debian
    minEvaluatedRules: 1
    oscapProfiles: {server: p}
roles:
  - id: r
    oscapBase: server
imageExceptions:
  - id: EXC-1
    justification: j
    ruleIds: [rule_ex]
    approvedBy: sec
    reviewBy: "2027-01-31"
`

func parse(t *testing.T, additions string) (*Catalog, error) {
	t.Helper()
	return Parse([]byte(base + "imageAdditions:\n" + additions))
}

func TestImageAdditionsScopedByDistro(t *testing.T) {
	c, err := parse(t, `
  - id: ADD-1
    threat: t
    ruleIds: [rule_all]
    approvedBy: sec
    reviewBy: "2027-01-31"
  - id: ADD-2
    threat: t
    ruleIds: [rule_a]
    values: {var_y: two}
    distros: [a]
    approvedBy: sec
    reviewBy: "2027-01-31"
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ImageAdditionRules("a"); !slices.Equal(got, []string{"rule_all", "rule_a"}) {
		t.Errorf("rules on a = %v", got)
	}
	if got := c.ImageAdditionRules("b"); !slices.Equal(got, []string{"rule_all"}) {
		t.Errorf("rules on b = %v", got)
	}
	if v := c.ImageValues("a"); v["var_x"] != "one" || v["var_y"] != "two" {
		t.Errorf("values on a = %v", v)
	}
	if v := c.ImageValues("b"); len(v) != 0 {
		t.Errorf("values on b = %v, want none", v)
	}
}

func TestImageAdditionsRejected(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"missing threat": {`
  - id: ADD-1
    ruleIds: [r1]
    approvedBy: sec
    reviewBy: "2027-01-31"
`, "needs ruleIds, threat"},
		"bad date": {`
  - id: ADD-1
    threat: t
    ruleIds: [r1]
    approvedBy: sec
    reviewBy: "31/01/2027"
`, "not YYYY-MM-DD"},
		"repeated ID": {`
  - id: ADD-1
    threat: t
    ruleIds: [r1]
    approvedBy: sec
    reviewBy: "2027-01-31"
  - id: ADD-1
    threat: t
    ruleIds: [r2]
    approvedBy: sec
    reviewBy: "2027-01-31"
`, "empty or repeated"},
		"unknown distro": {`
  - id: ADD-1
    threat: t
    ruleIds: [r1]
    distros: [zz]
    approvedBy: sec
    reviewBy: "2027-01-31"
`, "unknown distro zz"},
		"added and excepted": {`
  - id: ADD-1
    threat: t
    ruleIds: [rule_ex]
    approvedBy: sec
    reviewBy: "2027-01-31"
`, "both an image addition and an image exception"},
		"value conflicts with distro": {`
  - id: ADD-1
    threat: t
    ruleIds: [r1]
    values: {var_x: other}
    approvedBy: sec
    reviewBy: "2027-01-31"
`, "already \"one\""},
		"invalid value": {`
  - id: ADD-1
    threat: t
    ruleIds: [r1]
    values: {var_x: "a b"}
    approvedBy: sec
    reviewBy: "2027-01-31"
`, "invalid values entry"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(t, tc.yaml)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestRepoCatalogLoads(t *testing.T) {
	c, err := Load("../../catalog/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"rhel-8", "rhel-9"} {
		if c.Distro(d) == nil {
			t.Errorf("catalog has no %s", d)
		}
		if len(c.ImageAdditionRules(d)) == 0 {
			t.Errorf("%s gets no image additions", d)
		}
	}
	if v := c.ImageValues("ubuntu-24.04"); v["var_system_crypto_policy"] != "" {
		t.Error("Ubuntu must not get a system crypto policy (no such rule in its content)")
	}
}
