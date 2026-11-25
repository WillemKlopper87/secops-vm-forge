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
	// Hostile-looking (but valid) key comment must not break YAML or the shell.
	spec.SSHPublicKey = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl it's "me"`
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
	var sawKey, sawNonce bool
	for _, f := range doc.WriteFiles {
		if f.Path == "/etc/forge/requester.pub" && f.Content == spec.SSHPublicKey {
			sawKey = true
		}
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
