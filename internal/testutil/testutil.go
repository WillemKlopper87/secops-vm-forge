// Package testutil provides shared fixtures for tests.
package testutil

import (
	"testing"

	catalogdata "github.com/your-org/forge/catalog"
	"github.com/your-org/forge/internal/catalog"
	"github.com/your-org/forge/internal/imagereg"
	"github.com/your-org/forge/internal/manifest"
)

func Catalog(t testing.TB) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Parse(catalogdata.Catalog)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func Images(t testing.TB) imagereg.Registry {
	t.Helper()
	r, err := imagereg.ParseStatic(catalogdata.Images)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// DevSpec is a valid developer request.
func DevSpec() manifest.Spec {
	return manifest.Spec{
		Hostname:       "dev-ml-sandbox-01",
		Distro:         "ubuntu-24.04",
		Target:         "aws-eu-west-1",
		ComputeProfile: "engineering",
		LeaseDays:      180,
		Role:           "developer",
		Modules:        []manifest.ModuleRef{{ID: "docker-ce"}, {ID: "python-312"}, {ID: "k8s-cli"}},
	}
}
