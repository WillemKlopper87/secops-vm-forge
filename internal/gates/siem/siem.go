// Package siem verifies end-to-end log delivery by searching for a nonce the
// host logged at the end of bootstrap. Finding it proves host -> forwarder ->
// TLS transport -> SIEM index, not merely that "some log" arrived.
package siem

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type Hit struct {
	IndexedAt time.Time
	Host      string
	Raw       string
}

// Searcher is implemented per SIEM product (Splunk search jobs API, Sentinel
// Log Analytics query API, Elastic _search). Use a read-only account scoped to
// the Linux host index. Return ErrNotFound when the event is not indexed yet.
type Searcher interface {
	FindNonce(ctx context.Context, hostname, requestID, nonce string) (Hit, error)
	// LastEvent returns the time of the newest event from hostname since
	// `since`, or ErrNotFound. Used by the fleet health check.
	LastEvent(ctx context.Context, hostname string, since time.Time) (time.Time, error)
}

var ErrNotFound = errors.New("siem: nonce not indexed yet")

// NonceLine is the exact line the host logs (via `logger -t forge-verify`).
func NonceLine(requestID, nonce string) string {
	return fmt.Sprintf("request_id=%s nonce=%s", requestID, nonce)
}

// Verify checks the hit came from the expected host. Retrying on ErrNotFound
// is the caller's job (Temporal activity retry policy).
func Verify(ctx context.Context, s Searcher, hostname, requestID, nonce string) (Hit, error) {
	h, err := s.FindNonce(ctx, hostname, requestID, nonce)
	if err != nil {
		return Hit{}, err
	}
	if h.Host != "" && h.Host != hostname {
		return Hit{}, fmt.Errorf("siem: nonce for %s arrived from host %q", hostname, h.Host)
	}
	return h, nil
}
