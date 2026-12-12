// Package bundle builds, signs, verifies and extracts provisioning bundles:
// a tar.gz of infra/ansible/provision plus a COMMIT file, with a detached
// Ed25519 signature (base64) over the exact archive bytes.
//
// forge-bundle (CI) builds and signs; forge-agent (on the VM) verifies against
// the public key baked into the golden image, checks COMMIT matches the commit
// pinned in the request, and only then extracts.
package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MaxSize bounds both the archive and any single extracted file.
const MaxSize = 256 << 20

// Build archives srcDir deterministically (sorted, fixed mtimes/owners) and
// adds COMMIT. Symlinks and special files are rejected: the extractor would
// refuse them anyway, so fail at build time instead of on a VM.
func Build(srcDir, commit string) ([]byte, error) {
	if commit == "" || strings.ContainsAny(commit, "\n\r") {
		return nil, errors.New("bundle: commit must be a single non-empty line")
	}
	var files []string
	err := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil || rel == "." {
			return err
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			return fmt.Errorf("bundle: symlink not allowed: %s", rel)
		case d.IsDir():
			// molecule/ holds CI test scaffolding; it never ships to VMs.
			if d.Name() == ".git" || d.Name() == "__pycache__" || d.Name() == "molecule" {
				return filepath.SkipDir
			}
		case !d.Type().IsRegular():
			return fmt.Errorf("bundle: special file not allowed: %s", rel)
		}
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)

	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	tw := tar.NewWriter(gz)
	epoch := time.Unix(0, 0).UTC()
	for _, rel := range files {
		full := filepath.Join(srcDir, rel)
		info, err := os.Stat(full)
		if err != nil {
			return nil, err
		}
		name := filepath.ToSlash(rel)
		if name == "COMMIT" {
			return nil, errors.New("bundle: source must not contain COMMIT")
		}
		hdr := &tar.Header{Name: name, ModTime: epoch, Uid: 0, Gid: 0, Format: tar.FormatPAX}
		if info.IsDir() {
			hdr.Typeflag, hdr.Name, hdr.Mode = tar.TypeDir, name+"/", 0o750
			if err := tw.WriteHeader(hdr); err != nil {
				return nil, err
			}
			continue
		}
		hdr.Typeflag, hdr.Size, hdr.Mode = tar.TypeReg, info.Size(), 0o640
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		f, err := os.Open(full) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
		if err != nil {
			return nil, err
		}
		_, err = io.Copy(tw, f)
		f.Close() // #nosec G104 -- best-effort close of read-only handle
		if err != nil {
			return nil, err
		}
	}
	c := []byte(commit + "\n")
	if err := tw.WriteHeader(&tar.Header{Name: "COMMIT", Typeflag: tar.TypeReg, Size: int64(len(c)), Mode: 0o640, ModTime: epoch, Format: tar.FormatPAX}); err != nil {
		return nil, err
	}
	tw.Write(c) // #nosec G104 -- write/flush to client or in-memory writer; error not actionable
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > MaxSize {
		return nil, fmt.Errorf("bundle: %d bytes exceeds %d", buf.Len(), MaxSize)
	}
	return buf.Bytes(), nil
}

// Sign returns the base64 signature file contents for archive.
func Sign(archive []byte, priv ed25519.PrivateKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, archive)) + "\n")
}

// ParsePublicKey decodes a base64 Ed25519 public key (as baked into images).
func ParsePublicKey(b64 string) (ed25519.PublicKey, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, errors.New("bundle: invalid Ed25519 public key")
	}
	return ed25519.PublicKey(k), nil
}

// ParsePrivateKey decodes a base64 Ed25519 seed (32 bytes) or full key (64).
func ParsePrivateKey(b64 string) (ed25519.PrivateKey, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	switch {
	case err != nil:
		return nil, errors.New("bundle: private key is not base64")
	case len(k) == ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(k), nil
	case len(k) == ed25519.PrivateKeySize:
		return ed25519.PrivateKey(k), nil
	}
	return nil, errors.New("bundle: private key must be a 32-byte seed or 64-byte key")
}

// VerifyAndExtract checks the signature, extracts into a temp dir, checks the
// embedded COMMIT, then atomically replaces dest.
func VerifyAndExtract(archive, sigB64 []byte, pub ed25519.PublicKey, commit, dest string) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigB64)))
	if err != nil {
		return errors.New("bundle: invalid signature encoding")
	}
	if !ed25519.Verify(pub, archive, sig) {
		return errors.New("bundle: signature verification FAILED")
	}
	tmp := dest + ".new"
	_ = os.RemoveAll(tmp)
	if err := extractTarGz(bytes.NewReader(archive), tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	got, err := os.ReadFile(filepath.Join(tmp, "COMMIT")) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil || strings.TrimSpace(string(got)) != commit {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("bundle: commit %q does not match pinned %q", strings.TrimSpace(string(got)), commit)
	}
	_ = os.RemoveAll(dest)
	return os.Rename(tmp, dest)
}

// extractTarGz extracts regular files and directories only, rejecting
// absolute paths, ".." traversal, symlinks and device files.
func extractTarGz(r io.Reader, dest string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	root, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return err
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		clean := path.Clean(h.Name)
		if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(h.Name, `\`) {
			return fmt.Errorf("bundle: unsafe path %q", h.Name)
		}
		target := filepath.Join(root, filepath.FromSlash(clean))
		if target != root && !strings.HasPrefix(target, root+string(filepath.Separator)) {
			return fmt.Errorf("bundle: unsafe path %q", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640) // #nosec G304,G302 -- path comes from operator-supplied flags/config, not remote input; bundle artifact is group-readable by design
			if err != nil {
				return err
			}
			n, err := io.Copy(f, io.LimitReader(tr, MaxSize+1))
			cerr := f.Close()
			if err != nil {
				return err
			}
			if cerr != nil {
				return cerr
			}
			if n > MaxSize {
				return fmt.Errorf("bundle: %q too large", h.Name)
			}
		default:
			return fmt.Errorf("bundle: unsupported entry type %c for %q", h.Typeflag, h.Name)
		}
	}
}
