package baseline_test

import (
	"strings"
	"testing"

	catalogdata "github.com/WillemKlopper87/secops-vm-forge/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/baseline"
	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
)

func load(t *testing.T) (*baseline.Baseline, *catalog.Catalog) {
	t.Helper()
	cat, err := catalog.Parse(catalogdata.Catalog)
	if err != nil {
		t.Fatal(err)
	}
	b, err := baseline.Parse(catalogdata.Baseline, cat)
	if err != nil {
		t.Fatal(err)
	}
	return b, cat
}

func find(t *testing.T, secs []baseline.SectionView, id string) *baseline.View {
	t.Helper()
	for _, s := range secs {
		for i := range s.Views {
			if s.Views[i].ID == id {
				return &s.Views[i]
			}
		}
	}
	return nil
}

func TestEmbeddedBaselineCoversEveryDistroAndRole(t *testing.T) {
	b, cat := load(t)
	for _, d := range cat.Distros {
		for _, r := range cat.Roles {
			secs, sum := b.For(cat, &d, &r)
			if sum.Total < 50 || len(secs) < 8 {
				t.Errorf("%s/%s: %d controls in %d sections", d.ID, r.ID, sum.Total, len(secs))
			}
			for _, s := range secs {
				for _, v := range s.Views {
					if v.Status == "" {
						t.Errorf("%s/%s/%s: no status", d.ID, r.ID, v.ID)
					}
				}
			}
		}
	}
}

func TestStatusFollowsRegisters(t *testing.T) {
	b, cat := load(t)
	rocky, ubuntu := cat.Distro("rocky-9"), cat.Distro("ubuntu-24.04")
	server, dev, wks := cat.Role("server"), cat.Role("developer"), cat.Role("workstation")

	secs, _ := b.For(cat, rocky, server)
	if v := find(t, secs, "bootloader-password"); v.Status != baseline.StatusException || v.Register.ID != "EXC-IMG-001" {
		t.Errorf("bootloader password: %+v", v.Status)
	}
	if v := find(t, secs, "net-protocols"); v.Status != baseline.StatusAdded || v.Register.ID != "ADD-IMG-001" {
		t.Errorf("net protocols: %s", v.Status)
	}
	if v := find(t, secs, "kptr-restrict"); v.Status != baseline.StatusAdded {
		t.Errorf("kptr on rocky: %s", v.Status)
	}
	if v := find(t, secs, "audit-broad"); v.Status != baseline.StatusNotEnforced {
		t.Errorf("broad audit rules: %s", v.Status)
	}
	if v := find(t, secs, "ssh-forwarding"); v.Status != baseline.StatusEnforced || len(v.Relaxed) != 0 {
		t.Errorf("server forwarding: %s %v", v.Status, v.Relaxed)
	}
	if v := find(t, secs, "bootloader-perms"); !strings.Contains(v.Command, "/boot/grub2/") {
		t.Errorf("rhel check command: %q", v.Command)
	}

	secs, _ = b.For(cat, ubuntu, server)
	if v := find(t, secs, "kptr-restrict"); v.Status != baseline.StatusNotEnforced {
		t.Errorf("kptr on ubuntu (not in its content): %s", v.Status)
	}
	if find(t, secs, "crypto-policy") != nil {
		t.Error("ubuntu has no system crypto policy")
	}
	if v := find(t, secs, "firewall"); !strings.Contains(v.HowText, "ufw") {
		t.Errorf("ubuntu firewall text: %q", v.HowText)
	}

	// suid_dumpable is Level 1 in the Ubuntu benchmark: CIS applies it, the
	// additions register does not claim it.
	if v := find(t, secs, "suid-dumpable"); v.Status != baseline.StatusEnforced || v.EffectiveLevel != 1 || v.Register != nil {
		t.Errorf("suid_dumpable on ubuntu: L%d %s %+v", v.EffectiveLevel, v.Status, v.Register)
	}

	// RHEL 8's benchmark has the network modules and kernel sysctls at
	// Level 1, so they are CIS-enforced there, not additions.
	secs, _ = b.For(cat, cat.Distro("rhel-8"), server)
	for _, id := range []string{"net-protocols", "dmesg-restrict", "kptr-restrict", "suid-dumpable"} {
		if v := find(t, secs, id); v.Status != baseline.StatusEnforced || v.EffectiveLevel != 1 || v.Register != nil {
			t.Errorf("%s on rhel-8: L%d %s %+v", id, v.EffectiveLevel, v.Status, v.Register)
		}
	}

	secs, _ = b.For(cat, ubuntu, dev)
	if v := find(t, secs, "ssh-forwarding"); len(v.Relaxed) != 1 || v.Relaxed[0].ID != "EXC-DEV-002" {
		t.Errorf("developer forwarding relaxation: %v", v.Relaxed)
	}

	// usb-storage is Level 1 for servers and Level 2 for workstations, and
	// workstations use the Level 1 workstation profile.
	secs, _ = b.For(cat, ubuntu, wks)
	if v := find(t, secs, "usb-storage"); v.EffectiveLevel != 2 || v.Status != baseline.StatusNotEnforced {
		t.Errorf("workstation usb-storage: L%d %s", v.EffectiveLevel, v.Status)
	}
}

func TestRegisterRulesMustBeExplained(t *testing.T) {
	_, cat := load(t)
	cat.ImageAdditions = append(cat.ImageAdditions, catalog.ImageAddition{
		ID: "ADD-IMG-999", RuleIDs: []string{"xccdf_org.ssgproject.content_rule_brand_new"},
	})
	if _, err := baseline.Parse(catalogdata.Baseline, cat); err == nil || !strings.Contains(err.Error(), "brand_new") {
		t.Fatalf("unexplained addition accepted: %v", err)
	}
}

func TestRejectsBadItems(t *testing.T) {
	_, cat := load(t)
	for name, doc := range map[string]string{
		"cis on level 2": `{version: 1, sections: [{id: s1, title: S, items: [{id: x1, title: T, level: 2, enforcement: cis, what: w, why: y}]}]}`,
		"platform no by": `{version: 1, sections: [{id: s1, title: S, items: [{id: x1, title: T, level: 1, enforcement: platform, what: w, why: y}]}]}`,
		"unknown key":    `{version: 1, sections: [{id: s1, title: S, items: [{id: x1, title: T, level: 1, enforcement: none, what: w, why: y, how: {debain: z}}]}]}`,
		"unknown field":  `{version: 1, sections: [{id: s1, title: S, items: [{id: x1, title: T, level: 1, enforcement: none, what: w, why: y, colour: red}]}]}`,
		"bad levels key": `{version: 1, sections: [{id: s1, title: S, items: [{id: x1, title: T, level: 2, levels: {rhel-7: 1}, enforcement: cis, what: w, why: y}]}]}`,
		"levels all":     `{version: 1, sections: [{id: s1, title: S, items: [{id: x1, title: T, level: 2, levels: {all: 1}, enforcement: cis, what: w, why: y}]}]}`,
		"bad level 3":    `{version: 1, sections: [{id: s1, title: S, items: [{id: x1, title: T, level: 2, levels: {rhel-8: 3}, enforcement: none, what: w, why: y}]}]}`,
		"cis l2 levels":  `{version: 1, sections: [{id: s1, title: S, items: [{id: x1, title: T, level: 2, levels: {rhel-8: 2}, enforcement: cis, what: w, why: y}]}]}`,
	} {
		// Use a catalog without registers so only the item itself is judged.
		c := *cat
		c.ImageAdditions, c.ImageExceptions, c.Roles = nil, nil, nil
		if _, err := baseline.Parse([]byte(doc), &c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
