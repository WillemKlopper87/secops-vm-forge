package artifacts

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPutOpenRoundTrip(t *testing.T) {
	d := Dir{Root: t.TempDir()}
	ctx := context.Background()
	if err := d.Put(ctx, "req-1", "arf.xml", strings.NewReader("one")); err != nil {
		t.Fatal(err)
	}
	// Overwrite is allowed and leaves no temp file behind.
	if err := d.Put(ctx, "req-1", "arf.xml", strings.NewReader("two")); err != nil {
		t.Fatal(err)
	}
	rc, err := d.Open(ctx, "req-1", "arf.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if b, _ := io.ReadAll(rc); string(b) != "two" {
		t.Fatalf("content = %q", b)
	}
	if _, err := os.Stat(filepath.Join(d.Root, "req-1", "arf.xml.tmp")); !os.IsNotExist(err) {
		t.Errorf("temp file left behind: %v", err)
	}
	fi, _ := os.Stat(filepath.Join(d.Root, "req-1", "arf.xml"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("perm = %v, want 0600", fi.Mode().Perm())
	}
}

func TestInvalidNames(t *testing.T) {
	d := Dir{Root: t.TempDir()}
	ctx := context.Background()
	tests := []struct{ name, req, file string }{
		{"traversal in request", "../etc", "x"},
		{"traversal in file", "req", "../x"},
		{"slash", "a/b", "x"},
		{"empty request", "", "x"},
		{"empty file", "req", ""},
		{"leading dot", "req", ".hidden"},
		{"too long", strings.Repeat("a", 129), "x"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := d.Put(ctx, tc.req, tc.file, strings.NewReader("x")); err == nil {
				t.Error("Put: expected error")
			}
			if _, err := d.Open(ctx, tc.req, tc.file); err == nil || !strings.Contains(err.Error(), "invalid name") {
				t.Errorf("Open: err = %v", err)
			}
		})
	}
}

func TestOpenMissing(t *testing.T) {
	if _, err := (Dir{Root: t.TempDir()}).Open(context.Background(), "r", "nope"); !os.IsNotExist(err) {
		t.Fatalf("err = %v", err)
	}
}
