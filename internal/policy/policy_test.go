package policy_test

import (
	"context"
	"testing"

	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/policy"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
)

func TestDecisions(t *testing.T) {
	ctx := context.Background()
	eng, err := policy.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cat := testutil.Catalog(t)
	room := policy.Quota{MaxVMs: 3, MaxVCPU: 16}
	full := policy.Quota{MaxVMs: 3, ActiveVMs: 3, MaxVCPU: 16}

	server := testutil.DevSpec()
	server.Role, server.Hostname, server.TicketRef, server.Modules = "server", "srv-api-01", "CHG-1", nil

	adhoc := testutil.DevSpec()
	adhoc.AdHocExceptions = []manifest.ExceptionReq{{RuleID: "r", Justification: "needs privileged ports for test harness"}}

	heavy := testutil.DevSpec()
	heavy.ComputeProfile = "heavy"

	cases := []struct {
		name   string
		spec   manifest.Spec
		quota  policy.Quota
		tier   string
		denied bool
	}{
		{"developer within quota", testutil.DevSpec(), room, manifest.TierAutoApproved, false},
		{"developer over quota", testutil.DevSpec(), full, manifest.TierSecurityReview, false},
		{"server", server, room, manifest.TierTeamLead, false},
		{"ad-hoc exception", adhoc, room, manifest.TierSecurityReview, false},
		{"heavy is 8 vCPU, allowed", heavy, room, manifest.TierAutoApproved, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := manifest.Request{Spec: tc.spec, Metadata: manifest.Metadata{Owner: "u@corp.io"}}
			d, err := eng.Decide(ctx, req, *cat.Profile(tc.spec.ComputeProfile), tc.quota)
			if err != nil {
				t.Fatal(err)
			}
			if d.Tier != tc.tier {
				t.Errorf("tier = %s, want %s", d.Tier, tc.tier)
			}
			if d.Allowed() == tc.denied {
				t.Errorf("deny = %v", d.Deny)
			}
		})
	}
}
