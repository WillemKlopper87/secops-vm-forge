package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"go.temporal.io/sdk/client"
)

// TemporalOptions builds the Temporal client options shared by forge-api and
// forge-worker from the environment (the same names the Temporal CLI uses):
//
//	TEMPORAL_ADDRESS          frontend host:port (default localhost:7233)
//	TEMPORAL_TLS_CA           CA that signed the server certificate
//	TEMPORAL_TLS_CERT/_KEY    this service's client certificate and key
//	TEMPORAL_TLS_SERVER_NAME  name in the server certificate (default "temporal")
//
// Temporal itself has no authentication: any client that can connect may
// signal workflows (approve a request, release a quarantined VM). With the
// TLS settings, the server requires a client certificate from the Forge CA
// (deploy/control-plane/gen-temporal-certs.sh). Setting only some of them is
// an error rather than a silent fallback to plaintext. mTLS reports whether
// mutual TLS is on, so callers can warn when it is not.
func TemporalOptions() (opts client.Options, mTLS bool, err error) {
	opts.HostPort = Env("TEMPORAL_ADDRESS", client.DefaultHostPort)
	ca, cert, key := os.Getenv("TEMPORAL_TLS_CA"), os.Getenv("TEMPORAL_TLS_CERT"), os.Getenv("TEMPORAL_TLS_KEY")
	if ca == "" && cert == "" && key == "" {
		return opts, false, nil
	}
	if ca == "" || cert == "" || key == "" {
		return opts, false, errors.New("set all of TEMPORAL_TLS_CA, TEMPORAL_TLS_CERT and TEMPORAL_TLS_KEY, or none")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return opts, false, fmt.Errorf("temporal client certificate: %w", err)
	}
	pem, err := os.ReadFile(ca) // #nosec G703,G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return opts, false, fmt.Errorf("temporal CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return opts, false, errors.New("temporal CA: no PEM certificates in " + ca)
	}
	opts.ConnectionOptions.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		RootCAs:      pool,
		ServerName:   Env("TEMPORAL_TLS_SERVER_NAME", "temporal"),
		MinVersion:   tls.VersionTLS12,
	}
	return opts, true, nil
}
