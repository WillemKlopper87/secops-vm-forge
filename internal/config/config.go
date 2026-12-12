// Package config loads settings shared by forge-api and forge-worker from
// environment variables.
package config

import (
	"encoding/hex"
	"fmt"
	"os"

	catalogdata "github.com/WillemKlopper87/secops-vm-forge/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/catalog"
	"github.com/WillemKlopper87/secops-vm-forge/internal/imagereg"
)

func Env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// CallbackKey reads FORGE_CALLBACK_KEY (hex, >= 32 bytes). forge-api and
// forge-worker must share it. Generate with: openssl rand -hex 32
func CallbackKey() ([]byte, error) {
	v := os.Getenv("FORGE_CALLBACK_KEY")
	if v == "" {
		return nil, fmt.Errorf("FORGE_CALLBACK_KEY is required (openssl rand -hex 32)")
	}
	k, err := hex.DecodeString(v)
	if err != nil || len(k) < 32 {
		return nil, fmt.Errorf("FORGE_CALLBACK_KEY must be at least 32 bytes of hex")
	}
	return k, nil
}

// Catalog loads FORGE_CATALOG if set, otherwise the embedded default.
func Catalog() (*catalog.Catalog, error) {
	if p := os.Getenv("FORGE_CATALOG"); p != "" {
		return catalog.Load(p)
	}
	return catalog.Parse(catalogdata.Catalog)
}

// Images loads FORGE_IMAGES if set, otherwise the embedded seed.
func Images() (imagereg.Registry, error) {
	data := catalogdata.Images
	if p := os.Getenv("FORGE_IMAGES"); p != "" {
		b, err := os.ReadFile(p) // #nosec G703,G304 -- path comes from operator-supplied flags/config, not remote input
		if err != nil {
			return nil, err
		}
		data = b
	}
	return imagereg.ParseStatic(data)
}
