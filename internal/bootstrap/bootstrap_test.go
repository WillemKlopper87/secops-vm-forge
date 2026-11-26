package bootstrap_test

import (
	"context"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/bootstrap"
	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
)

func TestRenderIsValidCloudConfig(t *testing.T) {
	spec := testutil.DevSpec()
	spec.SSHPublicKey = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@laptop`
	spec.TicketRef, spec.CostCenter = "CHG-1042", "CC-4410"
	req := manifest.Request{Metadata: manifest.Metadata{RequestID: "req-1", Owner: "u@corp.io"}, Spec: spec}
	r, err := manifest.Resolve(context.Background(), req, testutil.Catalog(t), testutil.Images(t))
	if err != nil {
		t.Fatal(err)
	}
	out, err := bootstrap.Render(bootstrap.Params{
		Resolved: r, Nonce: "abc", CallbackURL: "https://forge/cb/req-1", CallbackToken: "123.sig",
		BundleURL: "https://bundles/b.tgz", BundleCommit: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), "#cloud-config\n") {
		t.Fatal("missing #cloud-config header")
	}
	var doc struct {
		Hostname   string `json:"hostname"`
		WriteFiles []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		} `json:"write_files"`
		RunCmd [][]string `json:"runcmd"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("rendered user-data is not valid YAML: %v\n%s", err, out)
	}
	if doc.Hostname != "dev-ml-sandbox-01" {
		t.Errorf("hostname = %q", doc.Hostname)
	}
	var sawKey, sawNonce, sawVars bool
	for _, f := range doc.WriteFiles {
		if f.Path == "/etc/forge/requester.pub" && f.Content == spec.SSHPublicKey {
			sawKey = true
		}
		// Ansible gets server-controlled fields only, never requester free text.
		if f.Path == "/etc/forge/ansible-vars.json" {
			sawVars = true
			for _, free := range []string{"CHG-1042", "CC-4410", "me@laptop", "ticketRef", "costCenter", "sshPublicKey"} {
				if strings.Contains(f.Content, free) {
					t.Errorf("ansible-vars.json carries requester free text %q: %s", free, f.Content)
				}
			}
			if !strings.Contains(f.Content, `"linuxUser"`) || !strings.Contains(f.Content, `"modules"`) {
				t.Errorf("ansible-vars.json is missing playbook inputs: %s", f.Content)
			}
		}
	}
	if !sawVars {
		t.Error("ansible-vars.json not written")
	}
	if !strings.Contains(string(out), "-e @/etc/forge/ansible-vars.json") {
		t.Error("playbook is not run with the reduced vars file")
	}
	for _, c := range doc.RunCmd {
		if len(c) == 4 && c[0] == "logger" && c[3] == "request_id=req-1 nonce=abc" {
			sawNonce = true
		}
	}
	if !sawKey || !sawNonce {
		t.Errorf("key written: %v, nonce logged: %v", sawKey, sawNonce)
	}
}

// Free-text fields that would reach the VM must not carry template syntax,
// extra lines or extra keys.
func TestValidateRejectsInjection(t *testing.T) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	cases := map[string]func(*manifest.Spec){
		"jinja ticket":      func(s *manifest.Spec) { s.TicketRef = "{{ lookup('pipe','id') }}" },
		"jinja cost center": func(s *manifest.Spec) { s.CostCenter = "{% raw %}x" },
		"newline ticket":    func(s *manifest.Spec) { s.TicketRef = "CHG-1\nx" },
		"jinja key comment": func(s *manifest.Spec) { s.SSHPublicKey = key + " {{x}}" },
		"quoted comment":    func(s *manifest.Spec) { s.SSHPublicKey = key + ` it's "me"` },
		"second key":        func(s *manifest.Spec) { s.SSHPublicKey = key + " a\n" + key + " b" },
		"bad rule id": func(s *manifest.Spec) {
			s.AdHocExceptions = []manifest.ExceptionReq{{RuleID: "{{x}}", Justification: "a long enough justification text"}}
		},
	}
	for name, mut := range cases {
		s := testutil.DevSpec()
		mut(&s)
		if err := manifest.Validate(s, testutil.Catalog(t)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
