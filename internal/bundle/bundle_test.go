package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tree(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "roles", "x", "tasks"), 0o755)
	os.WriteFile(filepath.Join(d, "site.yml"), []byte("- hosts: all\n"), 0o644)
	os.WriteFile(filepath.Join(d, "roles", "x", "tasks", "main.yml"), []byte("---\n"), 0o644)
	return d
}

func TestBuildIsDeterministicAndRoundTrips(t *testing.T) {
	src := tree(t)
	a, err := Build(src, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Build(src, "abc123")
	if !bytes.Equal(a, b) {
		t.Fatal("two builds of the same tree differ; bundles must be reproducible")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	dest := filepath.Join(t.TempDir(), "bundle")
	if err := VerifyAndExtract(a, Sign(a, priv), pub, "abc123", dest); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "roles", "x", "tasks", "main.yml")); err != nil {
		t.Fatal("nested file not extracted")
	}
}

func TestVerifyRejects(t *testing.T) {
	src := tree(t)
	good, _ := Build(src, "abc123")
	pub, priv, _ := ed25519.GenerateKey(nil)
	otherPub, _, _ := ed25519.GenerateKey(nil)
	dest := filepath.Join(t.TempDir(), "b")

	tampered := append([]byte{}, good...)
	tampered[len(tampered)/2] ^= 1
	cases := map[string]error{
		"tampered":     VerifyAndExtract(tampered, Sign(good, priv), pub, "abc123", dest),
		"wrong key":    VerifyAndExtract(good, Sign(good, priv), otherPub, "abc123", dest),
		"wrong commit": VerifyAndExtract(good, Sign(good, priv), pub, "def456", dest),
	}
	for name, err := range cases {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Error("rejected bundle left files at dest")
	}
}

func TestExtractRejectsTraversalEvenWhenSigned(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, n := range []string{"COMMIT", "../../etc/cron.d/x"} {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
		tw.Write([]byte("x"))
	}
	tw.Close()
	gz.Close()
	pub, priv, _ := ed25519.GenerateKey(nil)
	err := VerifyAndExtract(buf.Bytes(), Sign(buf.Bytes(), priv), pub, "x", filepath.Join(t.TempDir(), "b"))
	if err == nil || !strings.Contains(err.Error(), "unsafe path") {
		t.Fatalf("traversal accepted: %v", err)
	}
}

func TestBuildRejectsSymlinksAndCommitFile(t *testing.T) {
	src := tree(t)
	os.WriteFile(filepath.Join(src, "COMMIT"), []byte("x"), 0o644)
	if _, err := Build(src, "abc"); err == nil {
		t.Fatal("source COMMIT accepted")
	}
	os.Remove(filepath.Join(src, "COMMIT"))
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "link")); err == nil {
		if _, err := Build(src, "abc"); err == nil {
			t.Fatal("symlink accepted")
		}
	}
}

func TestKeys(t *testing.T) {
	if _, err := ParsePrivateKey("AAAA"); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := ParsePublicKey("not base64!"); err == nil {
		t.Fatal("bad pubkey accepted")
	}
}
