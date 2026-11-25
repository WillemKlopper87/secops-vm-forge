package imagereg

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const manifest = `{
  "builds": [
    {"name": "rocky-9", "builder_type": "amazon-ebs", "artifact_id": "eu-west-1:ami-old", "packer_run_uuid": "run-1"},
    {"name": "ubuntu-24.04", "builder_type": "amazon-ebs", "artifact_id": "eu-west-1:ami-ubu", "packer_run_uuid": "run-2"},
    {"name": "rocky-9", "builder_type": "amazon-ebs", "artifact_id": "eu-west-1:ami-new,af-south-1:ami-za", "packer_run_uuid": "run-2"}
  ],
  "last_run_uuid": "run-2"
}`

func TestPackerManifest(t *testing.T) {
	a, err := LastArtifact([]byte(manifest), "rocky-9")
	if err != nil {
		t.Fatal(err)
	}
	if ami, err := a.AMIForRegion("eu-west-1"); err != nil || ami != "ami-new" {
		t.Fatalf("got %q %v, want ami-new from the latest run", ami, err)
	}
	if ami, _ := a.AMIForRegion("af-south-1"); ami != "ami-za" {
		t.Fatalf("multi-region: got %q", ami)
	}
	if _, err := a.AMIForRegion("us-east-1"); err == nil {
		t.Fatal("missing region accepted")
	}
	if _, err := LastArtifact([]byte(manifest), "debian-12"); err == nil {
		t.Fatal("unknown build accepted")
	}
}

func TestAppendStatic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "images.yaml")
	old := Image{Distro: "rocky-9", Target: "aws", Ref: "ami-1", BuiltAt: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}
	newer := Image{Distro: "rocky-9", Target: "aws", Ref: "ami-2", BuiltAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
	if err := AppendStatic(p, old); err != nil {
		t.Fatal(err)
	}
	if err := AppendStatic(p, newer); err != nil {
		t.Fatal(err)
	}
	if err := AppendStatic(p, newer); err == nil {
		t.Fatal("duplicate registration accepted")
	}
	b, _ := readFile(p)
	reg, err := ParseStatic(b)
	if err != nil {
		t.Fatal(err)
	}
	if img, _ := reg.Latest(context.Background(), "rocky-9", "aws"); img.Ref != "ami-2" {
		t.Fatalf("latest = %s", img.Ref)
	}
}

func TestResolveRef(t *testing.T) {
	const v = "2026.12.1"
	az := "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-img/providers/Microsoft.Compute/galleries/forge/images/rocky-9-cis-l1/versions/" + v
	cases := []struct {
		provider, ref, want string
		ok                  bool
	}{
		{"azure", az, az, true},
		{"azure", strings.Replace(az, v, "2026.11.9", 1), "", false}, // wrong version
		{"azure", "/subscriptions/x/whatever", "", false},
		{"vsphere", "forge-templates/forge-rocky-9-cis-l1-" + v, "forge-templates/forge-rocky-9-cis-l1-" + v, true},
		{"vsphere", "forge-templates/../x " + v, "", false},
		{"gcp", "x", "", false},
	}
	for _, c := range cases {
		got, err := ResolveRef(c.provider, PackerArtifact{}, "", c.ref, v)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s %q: got %q, %v", c.provider, c.ref, got, err)
		}
	}
	a := PackerArtifact{ArtifactID: "eu-west-1:ami-9"}
	if got, err := ResolveRef("aws", a, "eu-west-1", "", v); err != nil || got != "ami-9" {
		t.Errorf("aws: %q %v", got, err)
	}
}
