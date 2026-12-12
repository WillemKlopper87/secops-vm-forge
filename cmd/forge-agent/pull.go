package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/WillemKlopper87/secops-vm-forge/internal/bundle"
)

// cmdPull downloads the provisioning bundle and its detached signature
// (<url>.sig), verifies it against the key baked into the image, checks the
// embedded COMMIT matches the commit pinned in the request, and extracts it.
func cmdPull(args []string) error {
	fs := flag.NewFlagSet("pull", flag.ExitOnError)
	u := fs.String("url", "", "bundle URL (https)")
	commit := fs.String("commit", "", "expected bundle commit")
	dest := fs.String("dest", "/var/lib/forge/bundle", "extract to")
	pubPath := fs.String("pubkey", "/etc/forge/bundle.pub", "base64 Ed25519 public key")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	pu, err := url.Parse(*u)
	if err != nil || pu.Scheme != "https" {
		return errors.New("pull: --url must be https")
	}
	if *commit == "" {
		return errors.New("pull: --commit is required")
	}
	pubB64, err := os.ReadFile(*pubPath)
	if err != nil {
		return err
	}
	pub, err := bundle.ParsePublicKey(string(pubB64))
	if err != nil {
		return err
	}
	archive, err := fetch(*u, bundle.MaxSize)
	if err != nil {
		return err
	}
	sig, err := fetch(*u+".sig", 1024)
	if err != nil {
		return err
	}
	if err := bundle.VerifyAndExtract(archive, sig, pub, *commit, *dest); err != nil {
		return err
	}
	fmt.Println("bundle", *commit, "verified and extracted to", *dest)
	return nil
}

func fetch(u string, limit int64) ([]byte, error) {
	c := &http.Client{Timeout: 5 * time.Minute}
	var lastErr error
	for attempt := range 5 {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*attempt) * 2 * time.Second)
		}
		resp, err := c.Get(u)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close() // #nosec G104 -- best-effort close of read-only handle
		switch {
		case err != nil:
			lastErr = err
		case resp.StatusCode != http.StatusOK:
			lastErr = fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
		case int64(len(body)) > limit:
			return nil, fmt.Errorf("GET %s: larger than %d bytes", u, limit)
		default:
			return body, nil
		}
	}
	return nil, lastErr
}
