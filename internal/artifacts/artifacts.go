// Package artifacts stores per-request files uploaded by hosts (OpenSCAP ARF,
// software baseline). Dir is the dev implementation; production should use
// object storage with server-side encryption and retention.
package artifacts

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var safeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

type Dir struct{ Root string }

func (d Dir) path(requestID, name string) (string, error) {
	if !safeName.MatchString(requestID) || !safeName.MatchString(name) {
		return "", fmt.Errorf("artifacts: invalid name %q/%q", requestID, name)
	}
	return filepath.Join(d.Root, requestID, name), nil
}

func (d Dir) Put(_ context.Context, requestID, name string, r io.Reader) error {
	p, err := d.path(requestID, name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close() // #nosec G104 -- best-effort close of read-only handle
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (d Dir) Open(_ context.Context, requestID, name string) (io.ReadCloser, error) {
	p, err := d.path(requestID, name)
	if err != nil {
		return nil, err
	}
	return os.Open(p) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
}
