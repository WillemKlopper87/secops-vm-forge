package manifest_test

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
)

func TestValidateAcceptsDevRequest(t *testing.T) {
	if err := manifest.Validate(testutil.DevSpec(), testutil.Catalog(t)); err != nil {
		t.Fatalf("expected valid, got %v", err)
	}
}

func TestValidateRejects(t *testing.T) {
	cat := testutil.Catalog(t)
	cases := map[string]struct {
		mut   func(*manifest.Spec)
		field string
	}{
		"uppercase hostname":  {func(s *manifest.Spec) { s.Hostname = "Dev-Box" }, "spec.hostname"},
		"wrong role prefix":   {func(s *manifest.Spec) { s.Hostname = "srv-box-01" }, "spec.hostname"},
		"unknown distro":      {func(s *manifest.Spec) { s.Distro = "arch" }, "spec.distro"},
		"bad lease":           {func(s *manifest.Spec) { s.LeaseDays = 30 }, "spec.leaseDays"},
		"uncatalogued module": {func(s *manifest.Spec) { s.Modules = append(s.Modules, manifest.ModuleRef{ID: "curl-bash"}) }, "spec.modules[3]"},
		"version not pinned":  {func(s *manifest.Spec) { s.Modules[0].Version = "26.0.0" }, "spec.modules[0]"},
		"duplicate module":    {func(s *manifest.Spec) { s.Modules = append(s.Modules, manifest.ModuleRef{ID: "docker-ce"}) }, "spec.modules[3]"},
		"bad ssh key":         {func(s *manifest.Spec) { s.SSHPublicKey = "ssh-rsa notakey" }, "spec.sshPublicKey"},
		"short justification": {func(s *manifest.Spec) {
			s.AdHocExceptions = []manifest.ExceptionReq{{RuleID: "x", Justification: "need it"}}
		}, "spec.adHocExceptions[0]"},
		"server needs ticket": {func(s *manifest.Spec) { s.Role, s.Hostname, s.Modules = "server", "srv-api-01", nil }, "spec.ticketRef"},
		"docker not for servers": {func(s *manifest.Spec) {
			s.Role, s.Hostname, s.TicketRef = "server", "srv-api-01", "CHG-1"
			s.Modules = s.Modules[:1]
		}, "spec.modules[0]"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := testutil.DevSpec()
			tc.mut(&s)
			v, ok := manifest.AsValidation(manifest.Validate(s, cat))
			if !ok {
				t.Fatalf("expected validation errors")
			}
			for _, e := range v {
				if e.Field == tc.field {
					return
				}
			}
			t.Fatalf("expected error on %s, got %v", tc.field, v)
		})
	}
}

func TestResolvePinsEverything(t *testing.T) {
	req := manifest.Request{
		Metadata: manifest.Metadata{RequestID: "req-20261125-abc123", Owner: "a.van.der.merwe@corp.io",
			CreatedAt: time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)},
		Spec: testutil.DevSpec(),
	}
	r, err := manifest.Resolve(context.Background(), req, testutil.Catalog(t), testutil.Images(t))
	if err != nil {
		t.Fatal(err)
	}
	if r.Resolution.ImageRef != "ami-0123456789abcdef0" || r.Resolution.InstanceSize != "m6i.xlarge" {
		t.Errorf("unexpected resolution: %+v", r.Resolution)
	}
	if len(r.Resolution.AllowedFailRules) != 3 {
		t.Errorf("developer standing exceptions not carried: %v", r.Resolution.AllowedFailRules)
	}
	if want := time.Date(2027, 5, 24, 0, 0, 0, 0, time.UTC); !r.Resolution.LeaseExpiresAt.Equal(want) {
		t.Errorf("lease expiry %v, want %v", r.Resolution.LeaseExpiresAt, want)
	}
	if !r.Telemetry.Falcon.Enabled || !r.Telemetry.SIEM.LockedByPolicy {
		t.Error("telemetry must always be enabled and locked")
	}
}

func TestFalconTagsAreSanitised(t *testing.T) {
	tags := manifest.FalconTags(
		manifest.Metadata{RequestID: "req-1", Owner: "a.van.der.merwe@corp.io"},
		manifest.Spec{Role: "developer", Target: "aws-eu-west-1", Distro: "ubuntu-24.04"},
	)
	ok := regexp.MustCompile(`^[A-Za-z0-9_/-]+$`)
	for _, tag := range tags {
		if !ok.MatchString(tag) {
			t.Errorf("tag %q has characters Falcon rejects", tag)
		}
	}
	if !strings.Contains(strings.Join(tags, ","), "forge/owner/a-van-der-merwe") {
		t.Errorf("owner tag missing or wrong: %v", tags)
	}
}

func TestDisabledRoleRejected(t *testing.T) {
	cat := testutil.Catalog(t)
	cat.Role("server").Disabled = "maintenance"
	s := testutil.DevSpec()
	s.Role, s.Hostname, s.TicketRef, s.Modules = "server", "srv-x-01", "CHG-1", nil
	v, ok := manifest.AsValidation(manifest.Validate(s, cat))
	if !ok || v[0].Field != "spec.role" || !strings.Contains(v[0].Msg, "maintenance") {
		t.Fatalf("disabled role accepted or wrong error: %v", v)
	}
}

func TestWorkstationOnEveryTarget(t *testing.T) {
	for _, target := range []string{"aws-eu-west-1", "azure-za-north", "onprem-vsphere"} {
		s := testutil.DevSpec()
		s.Role, s.Hostname, s.Target = "workstation", "wks-analyst-01", target
		s.Modules = []manifest.ModuleRef{{ID: "python-312"}}
		r, err := manifest.Resolve(context.Background(), manifest.Request{Metadata: manifest.Metadata{RequestID: "req-1", Owner: "a@corp.io"}, Spec: s},
			testutil.Catalog(t), testutil.Images(t))
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		if r.Resolution.OSCAPProfile != "xccdf_forge_profile_workstation" || len(r.Resolution.AllowedFailRules) != 1 {
			t.Errorf("%s: workstation must scan with its own profile and EXC-WKS-001: %+v", target, r.Resolution)
		}
	}
}
