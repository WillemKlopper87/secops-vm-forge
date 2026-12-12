package tailor

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/testutil"
)

func TestGenerateCoversEveryDistroAndBase(t *testing.T) {
	cat := testutil.Catalog(t)
	out, err := Generate(cat)
	if err != nil {
		t.Fatal(err)
	}
	if want := len(cat.Distros) * len(cat.OSCAPBases()); len(out) != want || want == 0 {
		t.Fatalf("got %d files, want %d", len(out), want)
	}
	for _, d := range cat.Distros {
		for _, base := range cat.OSCAPBases() {
			name := catalog.TailoringFile(d.ID, base)
			body, ok := out[name]
			if !ok {
				t.Fatalf("missing %s", name)
			}
			s := string(body)
			if !strings.Contains(s, catalog.TailoredProfileID(base)) || !strings.Contains(s, d.OSCAPProfiles[base]) {
				t.Errorf("%s lacks profile ids", name)
			}
			if !strings.Contains(s, cat.Version) {
				t.Errorf("%s lacks catalog version in title", name)
			}
		}
	}
}

func TestGenerateDeterministic(t *testing.T) {
	cat := testutil.Catalog(t)
	a, err := Generate(cat)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Generate(cat)
	for k, v := range a {
		if !bytes.Equal(v, b[k]) {
			t.Errorf("%s differs between runs", k)
		}
	}
}

func TestGenerateUnparsableVersionFallsBack(t *testing.T) {
	cat := testutil.Catalog(t)
	cat.Version = "not-a-version"
	if _, err := Generate(cat); err != nil {
		t.Fatal(err)
	}
}

func TestFullValueIDs(t *testing.T) {
	got := fullValueIDs(map[string]string{"a": "1"})
	if got[catalog.OSCAPValuePrefix+"a"] != "1" || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}
