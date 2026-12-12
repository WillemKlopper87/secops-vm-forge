// Command forge-bundle builds and signs the provisioning bundle in CI.
//
//	forge-bundle keygen -out-dir keys/              # once; store the private key in a secret manager
//	forge-bundle build  -src infra/ansible/provision -commit $(git rev-parse HEAD) -out dist/
//	                    (signs when FORGE_BUNDLE_SIGNING_KEY holds the base64 private key)
//	forge-bundle verify -bundle dist/bundle-<commit>.tar.gz -commit <commit> -pubkey <base64>
//
// Upload bundle-<commit>.tar.gz and its .sig side by side; set the worker's
// FORGE_BUNDLE_URL / FORGE_BUNDLE_COMMIT to match.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WillemKlopper87/secops-vm-forge/internal/bundle"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: forge-bundle keygen|build|verify [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "build":
		err = build(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "forge-bundle:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	dir := fs.String("out-dir", ".", "directory for bundle-signing.key / bundle-signing.pub")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	keyPath := filepath.Join(*dir, "bundle-signing.key")
	if _, err := os.Stat(keyPath); err == nil {
		return fmt.Errorf("%s exists; refusing to overwrite a signing key", keyPath)
	}
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := os.WriteFile(filepath.Join(*dir, "bundle-signing.pub"), []byte(pubB64+"\n"), 0o644); err != nil { // #nosec G306 -- non-secret output file, world-readable by design
		return err
	}
	fmt.Println("public key (forge_bundle_pubkey / BUNDLE_PUBKEY):", pubB64)
	fmt.Println("move", keyPath, "into your secret manager and delete it from disk")
	return nil
}

func build(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	src := fs.String("src", "infra/ansible/provision", "bundle source directory")
	commit := fs.String("commit", "", "Git commit being bundled")
	out := fs.String("out", "dist", "output directory")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError

	archive, err := bundle.Build(*src, *commit)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil { // #nosec G301 -- non-secret output directory, world-readable by design
		return err
	}
	name := filepath.Join(*out, "bundle-"+*commit+".tar.gz")
	if err := os.WriteFile(name, archive, 0o644); err != nil { // #nosec G306 -- non-secret output file, world-readable by design
		return err
	}
	fmt.Println("wrote", name, len(archive), "bytes")

	keyB64 := os.Getenv("FORGE_BUNDLE_SIGNING_KEY")
	if keyB64 == "" {
		fmt.Println("FORGE_BUNDLE_SIGNING_KEY not set: bundle is UNSIGNED and hosts will reject it")
		return nil
	}
	priv, err := bundle.ParsePrivateKey(keyB64)
	if err != nil {
		return err
	}
	if err := os.WriteFile(name+".sig", bundle.Sign(archive, priv), 0o644); err != nil { // #nosec G703,G306 -- path comes from operator-supplied flags/config, not remote input; non-secret output file, world-readable by design
		return err
	}
	fmt.Println("wrote", name+".sig")
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	path := fs.String("bundle", "", "bundle .tar.gz (signature read from <path>.sig)")
	commit := fs.String("commit", "", "expected commit")
	pubB64 := fs.String("pubkey", "", "base64 Ed25519 public key")
	fs.Parse(args) // #nosec G104 -- FlagSet uses ExitOnError
	if *path == "" || *commit == "" || *pubB64 == "" {
		return errors.New("verify: -bundle, -commit and -pubkey are required")
	}
	pub, err := bundle.ParsePublicKey(*pubB64)
	if err != nil {
		return err
	}
	archive, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(*path + ".sig")
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "forge-bundle-verify")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := bundle.VerifyAndExtract(archive, sig, pub, *commit, filepath.Join(dir, "b")); err != nil {
		return err
	}
	fmt.Println("OK: signature valid, commit", *commit)
	return nil
}
