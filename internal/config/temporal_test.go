package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeCert(t *testing.T, dir string) (cert, key string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	kd, _ := x509.MarshalECPrivateKey(k)
	cert, key = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	return cert, key
}

func TestTemporalOptions(t *testing.T) {
	cert, key := writeCert(t, t.TempDir())

	t.Setenv("TEMPORAL_ADDRESS", "127.0.0.1:7233")
	if o, on, err := TemporalOptions(); err != nil || on || o.ConnectionOptions.TLS != nil || o.HostPort != "127.0.0.1:7233" {
		t.Fatalf("no TLS settings: on=%v err=%v", on, err)
	}

	// Partial settings must not silently fall back to plaintext.
	t.Setenv("TEMPORAL_TLS_CA", cert)
	t.Setenv("TEMPORAL_TLS_CERT", cert)
	if _, _, err := TemporalOptions(); err == nil {
		t.Fatal("partial TLS settings accepted")
	}

	t.Setenv("TEMPORAL_TLS_KEY", key)
	o, on, err := TemporalOptions()
	if err != nil || !on {
		t.Fatalf("full TLS settings: on=%v err=%v", on, err)
	}
	c := o.ConnectionOptions.TLS
	if c == nil || len(c.Certificates) != 1 || c.RootCAs == nil || c.ServerName != "temporal" {
		t.Fatalf("TLS config incomplete: %+v", c)
	}

	t.Setenv("TEMPORAL_TLS_CA", key) // not a certificate
	if _, _, err := TemporalOptions(); err == nil {
		t.Fatal("CA file without certificates accepted")
	}
}
